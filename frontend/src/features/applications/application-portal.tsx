import StarOutlineRounded from "@mui/icons-material/StarOutlineRounded";
import StarRounded from "@mui/icons-material/StarRounded";
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  MenuItem,
  Stack,
  TextField,
} from "@mui/material";
import {
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import {
  Link,
  useLocation,
  useNavigation,
  useSearchParams,
} from "react-router-dom";
import { errorText } from "@/api/client";
import type { ViewDataMap } from "@/api/contracts";
import { DataList, ListIdentity } from "@/components/data-list";
import { Heading, Panel } from "@/components/page";
import { PageStepper } from "@/components/pagination";
import { MessageReturn } from "@/features/messaging/inbox-navigation";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { useAction } from "@/shared/use-action";
import { PortalDetail } from "./portal-detail";
import { endpoint, Open, Summary } from "./portal-item";

type Page = ViewDataMap["AdmissionView"];
const tabs = [
  ["all", "全部应用"],
  ["active", "已开通"],
  ["available", "可申请"],
  ["pending", "待审批"],
  ["favorites", "我的收藏"],
  ["recent", "最近打开"],
];
export function ApplicationPortal({
  data,
  ...actions
}: { data: Page } & Actions) {
  const [params, setParams] = useSearchParams();
  const location = useLocation();
  const { run, busy, error } = useAction();
  const app = params.get("app");
  const reminder = params.get("reminder");
  const tab = params.get("tab") || "all";
  const page = data.page;
  const anchor = useRef<HTMLButtonElement | null>(null);
  const change = useCallback(
    (name: string, value: string) => {
      if (name === "tab" && value === tab && !params.has("page")) return;
      const next = new URLSearchParams(params);
      if (value) next.set(name, value);
      else next.delete(name);
      if (name !== "page" && name !== "app") next.delete("page");
      next.delete("reminder");
      next.delete("launch_error");
      next.delete("space");
      next.delete("invitation");
      setParams(next, {
        preventScrollReset: name === "app",
        replace: name === "q" || (name === "app" && !value),
        state: location.state,
      });
    },
    [params, setParams, location.state, tab],
  );
  useEffect(() => {
    if (!app && anchor.current) {
      anchor.current.focus({ preventScroll: true });
      anchor.current = null;
    }
  }, [app]);
  const selected =
    app &&
    data.selected_app?.id === app &&
    (!reminder || data.reminder_id === reminder)
      ? data.selected_app
      : null;
  const close = () => change("app", "");
  const launchError = params.get("launch_error");
  return (
    <>
      <Heading
        title={t("我的应用")}
        description={t("打开已授权的应用，或申请新的访问权限。")}
        action={
          <Button component={Link} to="/account/requests" variant="outlined">
            {t("我的申请与邀请")}
          </Button>
        }
      />
      {error && <Alert severity="error">{error}</Alert>}
      <PortalFilters categories={data.categories} change={change}>
        <Stack direction="row" sx={{ gap: 1, flexWrap: "wrap", mb: 2 }}>
          {tabs.map(([value, label]) => (
            <Button
              key={value}
              aria-pressed={tab === value}
              variant={tab === value ? "contained" : "outlined"}
              onClick={() => change("tab", value)}
            >
              {t(label)}
            </Button>
          ))}
        </Stack>
        <Panel title={t("应用访问资格")}>
          <DataList
            label={t("我的应用")}
            rows={data.rows}
            rowKey={(a) => a.id}
            emptyText="暂无可用应用"
            columns={[
              {
                label: t("应用"),
                render: (a) => (
                  <Stack direction="row" sx={{ gap: 1, alignItems: "center" }}>
                    {a.status === "active" && (
                      <IconButton
                        aria-label={t(a.favorite ? "取消收藏" : "收藏应用")}
                        disabled={busy}
                        onClick={() =>
                          run(() =>
                            actions.mutate(
                              `${endpoint(a)}/preferences`,
                              {
                                action: a.favorite ? "unfavorite" : "favorite",
                              },
                              { refreshOnly: "page" },
                            ),
                          )
                        }
                      >
                        {a.favorite ? (
                          <StarRounded color="warning" />
                        ) : (
                          <StarOutlineRounded />
                        )}
                      </IconButton>
                    )}
                    <ListIdentity
                      name={a.name}
                      secondary={`${a.code} · ${a.category || t("未分类")}`}
                      avatar={{ src: a.logo_url, variant: "rounded" }}
                    />
                  </Stack>
                ),
              },
              { label: t("状态"), render: (a) => <Summary app={a} /> },
            ]}
            actions={(a) => (
              <>
                {a.status === "active" && !a.uses_client && (
                  <Open app={a} csrf={data.csrf_token} />
                )}
                <Button
                  onClick={(e) => {
                    anchor.current = e.currentTarget;
                    change("app", a.id);
                  }}
                >
                  {t(
                    a.uses_client && a.status === "active"
                      ? "选择空间"
                      : "应用详情",
                  )}
                </Button>
              </>
            )}
          />
          <PageStepper
            page={page}
            more={data.has_next}
            onPage={(n) => change("page", String(n))}
          />
        </Panel>
      </PortalFilters>
      <Dialog
        open={!!app}
        fullWidth
        maxWidth="sm"
        onClose={close}
        aria-labelledby="portal-title"
      >
        <DialogTitle id="portal-title">
          {selected?.name ?? t("应用详情")}
        </DialogTitle>
        <DialogContent dividers>
          {reminder && <MessageReturn />}
          {launchError &&
            [
              "portal_open_failed",
              "portal_entry_unavailable",
              "portal_space_changed",
            ].includes(launchError) && (
              <Alert severity="error">{errorText(launchError)}</Alert>
            )}
          {selected ? (
            <PortalDetail
              key={`${selected.id}:${params.get("space")}:${params.get("invitation")}`}
              app={selected}
              data={data}
              actions={actions}
            />
          ) : (
            <Alert severity="warning">{t("当前应用或提醒已不可用。")}</Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={close}>{t("关闭详情")}</Button>
        </DialogActions>
      </Dialog>
    </>
  );
}

// Only the controls and the inert wrapper depend on the local draft.
// Keep the catalogue mounted without rebuilding every row on each keystroke.
function PortalFilters({
  categories,
  change,
  children,
}: {
  categories: Page["categories"];
  change: (name: string, value: string) => void;
  children: ReactNode;
}) {
  const [params] = useSearchParams();
  const location = useLocation();
  const app = params.get("app");
  const q = params.get("q") ?? "";
  const navigation = useNavigation();
  const navigating = navigation.state !== "idle";
  const [draft, setDraft] = useState<string>();
  const search = draft ?? q;
  useLayoutEffect(() => {
    // A previous navigation may finish between two keystrokes. Only release
    // the local draft once the router has committed that exact value.
    if (draft === undefined || app) return;
    if (draft === q) {
      if (!navigating) setDraft(undefined);
      return;
    }
    if (navigation.location) {
      const { pathname, search } = navigation.location;
      if (
        pathname !== location.pathname ||
        (new URLSearchParams(search).get("q") ?? "") === draft
      )
        return;
    }
    const timer = setTimeout(() => change("q", draft), 250);
    return () => clearTimeout(timer);
  }, [
    draft,
    q,
    change,
    navigating,
    navigation.location,
    location.pathname,
    app,
  ]);
  return (
    <>
      <Stack direction={{ xs: "column", sm: "row" }} sx={{ gap: 2, mb: 2 }}>
        <TextField
          fullWidth
          label={t("搜索应用")}
          value={search}
          slotProps={{ htmlInput: { maxLength: 100 } }}
          onChange={(e) => setDraft(e.target.value)}
        />
        <TextField
          select
          label={t("应用分类")}
          disabled={navigating}
          sx={{ minWidth: 200 }}
          value={params.get("category") || "all"}
          onChange={(e) =>
            change("category", e.target.value === "all" ? "" : e.target.value)
          }
        >
          <MenuItem value="all">{t("全部分类")}</MenuItem>
          <MenuItem value="none">{t("未分类")}</MenuItem>
          {categories.map((c) => (
            <MenuItem key={c.id} value={c.id}>
              {c.name}
            </MenuItem>
          ))}
        </TextField>
      </Stack>
      <Box
        inert={navigating || search !== q}
        aria-busy={navigating || search !== q}
      >
        {children}
      </Box>
    </>
  );
}
