//! One hash per UTC minute. A boot UUID is an internal deduplication key, not a metric label.
use super::*;
use pero_cache_redis::{CacheCommandValue as Value, CommandArg};
use std::collections::{BTreeMap, BTreeSet};

// An interrupted publish can be repeated: replace the instance's cumulative
// snapshot instead of incrementing a second time. Expiry bounds restart churn.
const STORE: &str = r#"
if redis.call('HEXISTS',KEYS[1],ARGV[1])==0 and redis.call('HLEN',KEYS[1])>=16 then
  redis.call('HSET',KEYS[1],'partial','1')
  return 0
end
redis.call('HSET',KEYS[1],ARGV[1],ARGV[2])
redis.call('EXPIRE',KEYS[1],1020)
return 1"#;
// Bound both dimensions before fetching values. Even at the counter ceiling
// a v1 snapshot fits in 8 KiB. A bad publisher must not hide its healthy peers.
const READ: &str = r#"
local result={}
for i,key in ipairs(KEYS) do
  local n=redis.call('HLEN',key)
  local row={}
  if n<=16 or (n==17 and redis.call('HEXISTS',key,'partial')==1) then
    for _,id in ipairs(redis.call('HKEYS',key)) do
      if #id==36 and id:match('^[0-9a-f%-]+$') and redis.call('HSTRLEN',key,id)<=8192 then
        row[#row+1]=id
        row[#row+1]=redis.call('HGET',key,id)
      else
        row[#row+1]='partial'
        row[#row+1]='1'
      end
    end
  else
    row={'partial','1'}
  end
  result[i]=row
end
return result"#;

const HEARTBEAT_GRACE: i64 = 45;

#[derive(Serialize, Deserialize)]
struct Snapshot {
    at: i64,
    started: i64,
    sealed: bool,
    sample: Sample,
}

pub(super) struct Local {
    stamp: i64,
    total: Sample,
    observed: BTreeSet<i64>,
}
impl Local {
    pub(super) fn capture(window: &Window, stamp: i64) -> Self {
        let minute = stamp / 60;
        // The live local read itself covers this minute, even before the next
        // heartbeat. Never insert into the writer's window from the dashboard.
        let observed = window
            .minutes
            .iter()
            .map(|(m, _)| *m)
            .filter(|m| *m > minute - WINDOW as i64 && *m < minute)
            .chain([minute])
            .collect();
        Self {
            stamp,
            total: window.total(minute),
            observed,
        }
    }
}
pub(super) struct Aggregate {
    pub at: i64,
    pub total: Sample,
    pub instances: usize,
    pub shared: bool,
    pub missing: usize,
    pub stale: bool,
    pub first: i64,
}
impl Monitor {
    fn minute_key(&self, minute: i64) -> String {
        format!("pero:operations:v1:{{{}}}:{minute}", self.namespace)
    }
    pub(super) async fn flush(&self) -> Result<(), ()> {
        let (stamp, snapshots) = {
            let mut window = self.window();
            let stamp = now();
            let minute = stamp / 60;
            window.sample(minute);
            (
                stamp,
                window
                    .minutes
                    .iter()
                    .rev()
                    .take(2)
                    .filter(|(m, _)| *m >= minute - 1)
                    .map(|(m, s)| {
                        (
                            *m,
                            Sample {
                                routes: s.routes,
                                outcomes: s.outcomes,
                                ..Default::default()
                            },
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        };
        self.publish(stamp, snapshots).await
    }
    pub(super) async fn publish(
        &self,
        stamp: i64,
        snapshots: Vec<(i64, Sample)>,
    ) -> Result<(), ()> {
        let store = self.shared.as_ref().ok_or(())?;
        let boot = self.boot.to_string();
        for (m, sample) in snapshots {
            let key = self.minute_key(m);
            let data = serde_json::to_string(&Snapshot {
                at: stamp.min(m * 60 + 59),
                started: self.started,
                sealed: m < stamp / 60,
                sample,
            })
            .map_err(|_| ())?;
            let args = [
                CommandArg::str(STORE),
                1i64.into(),
                CommandArg::str(&key),
                CommandArg::str(&boot),
                CommandArg::str(&data),
            ];
            if store.command("EVAL", &args).await.map_err(|_| ())?.as_i64() != Some(1) {
                return Err(());
            }
        }
        Ok(())
    }
    async fn peers(&self, minute: i64) -> Result<Vec<Value>, ()> {
        let keys = (0..WINDOW)
            .map(|i| self.minute_key(minute - i as i64))
            .collect::<Vec<_>>();
        let mut args = vec![CommandArg::str(READ), (WINDOW as i64).into()];
        args.extend(keys.iter().map(|s| CommandArg::str(s)));
        match self.shared.as_ref().ok_or(())?.command("EVAL", &args).await {
            Ok(Value::Array(values)) if values.len() == WINDOW => Ok(values),
            _ => Err(()),
        }
    }
    #[cfg(test)]
    pub(super) async fn aggregate(&self) -> Aggregate {
        self.aggregate_at(now).await
    }
    pub(super) async fn aggregate_at(&self, clock: impl FnOnce() -> i64) -> Aggregate {
        let local = Local::capture(&self.window(), clock());
        let peers = self.peers(local.stamp / 60).await;
        self.combine(local, peers)
    }
    pub(super) fn combine(&self, local: Local, peers: Result<Vec<Value>, ()>) -> Aggregate {
        let Local {
            stamp,
            total,
            mut observed,
        } = local;
        let minute = stamp / 60;
        let mut out = Aggregate {
            at: stamp,
            total,
            instances: 1,
            shared: peers.is_ok(),
            missing: 0,
            stale: false,
            first: self.started,
        };
        let mut boots = BTreeMap::new();
        if let Ok(rows) = peers {
            for (offset, values) in rows.into_iter().enumerate() {
                let m = minute - offset as i64;
                let Value::Array(values) = values else {
                    out.stale = true;
                    continue;
                };
                for pair in values.chunks(2) {
                    let [Value::Bulk(id), Value::Bulk(payload)] = pair else {
                        out.stale = true;
                        continue;
                    };
                    let Some(boot) = std::str::from_utf8(id)
                        .ok()
                        .and_then(|v| Uuid::parse_str(v).ok())
                    else {
                        out.stale = true;
                        continue;
                    };
                    if boot == self.boot {
                        continue;
                    }
                    let Ok(snapshot) = serde_json::from_slice::<Snapshot>(payload) else {
                        out.stale = true;
                        continue;
                    };
                    let end = (m + 1) * 60;
                    let at_end = snapshot.at == end - 1;
                    if snapshot.at / 60 != m
                        || snapshot.at > stamp + HEARTBEAT_GRACE
                        || snapshot.started < 0
                        || snapshot.started > snapshot.at
                        || (snapshot.sealed && !at_end)
                        || !snapshot.sample.valid_peer_counts()
                    {
                        out.stale = true;
                        continue;
                    }
                    // Read newest first. Even a healthy local heartbeat must not
                    // conceal a missing interval on a different publisher.
                    let later = boots.insert(boot, (m, snapshot.started));
                    let gap = match later {
                        None => stamp - snapshot.at > HEARTBEAT_GRACE,
                        Some((last, start)) => last != m + 1 || start != snapshot.started,
                    };
                    // A current snapshot can arrive before the previous minute's
                    // final replacement. Allow three publishing intervals for it.
                    if gap || (!snapshot.sealed && stamp - end >= HEARTBEAT_GRACE) {
                        out.stale = true;
                    }
                    observed.insert(m);
                    out.first = out.first.min(snapshot.started);
                    out.total.merge(&snapshot.sample);
                }
            }
        }
        // A contiguous suffix can still be missing its first minutes. Bound the
        // expected prefix by both boot time and the first minute requested.
        let first = minute - WINDOW as i64 + 1;
        for (oldest, started) in boots.values().copied() {
            let expected = first.max(started / 60);
            if oldest > expected && stamp - (expected + 1) * 60 >= HEARTBEAT_GRACE {
                out.stale = true;
            }
        }
        out.instances = 1 + boots.len();
        out.missing = WINDOW - observed.len().min(WINDOW);
        out
    }
}
