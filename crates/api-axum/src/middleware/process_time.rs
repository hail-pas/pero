use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Instant,
};

use axum::{
    extract::MatchedPath,
    http::{HeaderValue, Request, Response, StatusCode, header::HeaderName},
};
use tower::{Layer, Service};

use crate::headers;

type ResponseFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

const SERVER_TIMING_HEADER: HeaderName = HeaderName::from_static(headers::SERVER_TIMING);
const X_PROCESS_TIME_MS_HEADER: HeaderName = HeaderName::from_static(headers::X_PROCESS_TIME_MS);

type Observer = fn(&str, StatusCode, f64);

pub fn process_time_layer() -> ProcessTimeLayer {
    ProcessTimeLayer::default()
}

#[derive(Debug, Clone, Copy)]
pub struct ProcessTimeLayer<F = Observer>(Option<F>);

impl Default for ProcessTimeLayer {
    fn default() -> Self {
        Self(None)
    }
}

impl ProcessTimeLayer {
    /// Pass the matched route template and the unrounded header measurement in milliseconds.
    pub fn on_response<F: Fn(&str, StatusCode, f64)>(self, observe: F) -> ProcessTimeLayer<F> {
        ProcessTimeLayer(Some(observe))
    }
}

impl<S, F: Clone> Layer<S> for ProcessTimeLayer<F> {
    type Service = ProcessTimeService<S, F>;

    fn layer(&self, inner: S) -> Self::Service {
        ProcessTimeService {
            inner,
            observe: self.0.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessTimeService<S, F = Observer> {
    inner: S,
    observe: Option<F>,
}

impl<S, F, ReqBody, ResBody> Service<Request<ReqBody>> for ProcessTimeService<S, F>
where
    F: Fn(&str, StatusCode, f64) + Send + Clone + 'static,
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = ResponseFuture<Result<Self::Response, Self::Error>>;

    #[inline]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let observation = self
            .observe
            .clone()
            .zip(request.extensions().get::<MatchedPath>().cloned());
        let started_at = Instant::now();
        let future = self.inner.call(request);

        Box::pin(async move {
            let mut response = future.await?;

            let elapsed_ms = started_at.elapsed().as_secs_f64() * 1_000.0;
            if let Some((observe, path)) = observation {
                observe(path.as_str(), response.status(), elapsed_ms);
            }
            insert_process_time_headers(response.headers_mut(), elapsed_ms);

            Ok(response)
        })
    }
}

#[inline]
fn insert_process_time_headers(headers: &mut axum::http::HeaderMap, elapsed_ms: f64) {
    let elapsed = format!("{elapsed_ms:.2}");

    let server_timing = format!("app;dur={elapsed}");

    // format! 生成的内容只包含 ASCII 数字、点号、分号和等号，
    // 理论上一定是合法 HeaderValue；这里仍保留 fallible 处理，避免运行时 panic。
    if let Ok(value) = HeaderValue::from_str(&server_timing) {
        headers.insert(SERVER_TIMING_HEADER, value);
    }

    if let Ok(value) = HeaderValue::from_str(&elapsed) {
        headers.insert(X_PROCESS_TIME_MS_HEADER, value);
    }
}
