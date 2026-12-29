import RefreshRounded from "@mui/icons-material/RefreshRounded";
import {
  Alert,
  Button,
  Typography,
  Box,
  LinearProgress,
  Snackbar,
} from "@mui/material";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  redirect,
  redirectDocument,
  ScrollRestoration,
  useLoaderData,
  useLocation,
  useNavigate,
  useNavigation,
  useRevalidator,
  type LoaderFunctionArgs,
} from "react-router-dom";
import {
  isEnrollmentPath,
  request,
  RequestError,
  requestErrorText,
  type ViewEnvelope,
  type Values,
} from "./api";
import type { Field } from "./forms";
import { ActionDialog, type ActionModal } from "./action-dialog";
import { t, useLocale, type Message } from "./i18n";
import { Layout } from "./layout";
import { AuthLayout } from "./components/auth-layout";
import { PageContent } from "./page-content";
import { portalRefreshAt } from "./application-portal";
import { usePendingApprovals } from "./pending-approvals";
import { inboxChanged } from "./use-inbox-summary";
import { canReviewAppRequests } from "./permissions";
import { isStandaloneSecurity } from "./security-center";
import type { Actions } from "./shared";

function documentNavigation(url: URL) {
  return (
    url.origin !== window.location.origin ||
    url.pathname.startsWith("//") ||
    url.pathname.startsWith("/oauth2") ||
    (url.pathname.includes("/social/") && !url.pathname.endsWith("/link"))
  );
}

// Only the query input remains editable while replacing catalogue results.
function searchOnly(current: string, destination: string) {
  const from = new URLSearchParams(current);
  const to = new URLSearchParams(destination);
  if (from.has("app") || to.has("app") || from.get("q") === to.get("q"))
    return false;
  for (const params of [from, to]) {
    params.delete("q");
    params.delete("page");
  }
  return from.toString() === to.toString();
}

// The router commits a location only after the server has resolved access and
// redirects. Existing content and its layout stay mounted while this runs.
let loaderSequence = 0;
export async function pageLoader(
  { request: navigation }: LoaderFunctionArgs,
  revalidating: boolean,
) {
  const sequence = ++loaderSequence;
  try {
    const url = new URL(navigation.url);
    // The two delivery queues load their own filtered pages.
    if (url.pathname === "/dashboard/notifications")
      url.searchParams.set("include_history", "false");
    const portal = url.pathname === "/account/applications";
    if (portal) url.searchParams.set("portal_version", "1");
    const result = await request(url.pathname + url.search, undefined, {
      signal: navigation.signal,
      portalRefresh: portal && revalidating,
    });
    if (!result.view && result.redirect) {
      const target = new URL(result.redirect, window.location.origin);
      return documentNavigation(target)
        ? redirectDocument(target.href)
        : redirect(target.pathname + target.search);
    }
    if (!result.view) throw new RequestError("invalid_response");
    const refreshAt =
      result.view === "AdmissionView" && result.data.portal_version === 1
        ? portalRefreshAt(result.data, url.searchParams.get("tab") === "recent")
        : undefined;
    return { payload: result, sequence, refreshAt };
  } catch (error) {
    if (navigation.signal.aborted) throw error;
    return { failure: error, sequence };
  }
}

export function InitialLoading() {
  return (
    <Box
      sx={{
        position: "fixed",
        inset: "0 0 auto",
        height: 3,
        zIndex: (theme) => theme.zIndex.modal + 1,
      }}
    >
      <LinearProgress aria-label={t("正在加载")} />
    </Box>
  );
}

export function App() {
  const { locale } = useLocale();
  const location = useLocation(),
    navigate = useNavigate();
  const loaded = useLoaderData<typeof pageLoader>();
  const pendingRequests = useRef(0);
  const [writing, setWriting] = useState(false);
  const navigation = useNavigation();
  const revalidator = useRevalidator();
  const activeRoute = useRef({ key: location.key });
  if (activeRoute.current.key !== location.key) {
    activeRoute.current = { key: location.key };
  }
  const [updated, setUpdated] = useState<{
    sequence: number;
    route: typeof activeRoute.current;
    payload: ViewEnvelope;
  }>();
  // A GET started before a mutation completed must not replace its newer view,
  // especially when that response contains one-time recovery credentials.
  const currentUpdate =
    updated?.route === activeRoute.current &&
    updated.sequence >= loaded.sequence
      ? updated
      : undefined;
  const payload = currentUpdate?.payload ?? loaded.payload;
  const failure = currentUpdate ? undefined : loaded.failure;
  const routeKey = location.pathname + location.search;
  const [notice, setNotice] = useState("");
  const [pendingNotice, setPendingNotice] = useState<{
    sourceKey: string;
    text: string;
  }>();
  useEffect(() => {
    if (navigation.state !== "idle") setNotice("");
    else if (pendingNotice && location.key !== pendingNotice.sourceKey) {
      // Navigation callbacks can resolve before React commits their destination.
      setNotice(pendingNotice.text);
      setPendingNotice(undefined);
    }
  }, [navigation.state, location.key, pendingNotice]);
  const [modalState, setModalState] = useState<{
    route: typeof activeRoute.current;
    value: ActionModal;
    open: boolean;
  }>();
  const modal =
    modalState?.route === activeRoute.current ? modalState.value : null;
  const setModal = (value: ActionModal | null) => {
    if (value) setModalState({ route: activeRoute.current, value, open: true });
    else setModalState((current) => current && { ...current, open: false });
  };
  const [showProgress, setShowProgress] = useState(false);
  const busy = navigation.state !== "idle" || revalidator.state !== "idle";
  useEffect(() => {
    if (!busy) {
      setShowProgress(false);
      return;
    }
    const timer = window.setTimeout(() => setShowProgress(true), 180);
    return () => window.clearTimeout(timer);
  }, [busy]);
  const setPayload = (next: ViewEnvelope) =>
    setUpdated({
      sequence: loaderSequence,
      route: activeRoute.current,
      payload: next,
    });
  const refresh = () => revalidator.revalidate();
  const csrfToken =
    payload?.data && "csrf_token" in payload.data
      ? payload.data.csrf_token
      : "";
  const layout =
    payload?.data && "layout" in payload.data ? payload.data.layout : undefined;
  const path = location.pathname;
  const access = layout?.admin_access;
  const approvalScope =
    path.startsWith("/dashboard") &&
    layout?.can_access_dashboard &&
    access &&
    canReviewAppRequests(layout)
      ? JSON.stringify([
          layout.user_username,
          access.super_admin,
          access.revision,
        ])
      : undefined;
  const [approvalRevision, setApprovalRevision] = useState(0);
  const pageApprovals =
    payload?.view === "DashboardOverviewView" ||
    payload?.view === "ApprovalQueueView"
      ? payload.data
      : undefined;
  const approvalQueue = usePendingApprovals(
    approvalScope,
    location.key,
    approvalRevision,
    pageApprovals,
  );
  const approvals = approvalQueue?.approvals;
  const showingRecoveryCodes =
    payload?.view === "SecurityView" && payload.data.codes.length > 0;
  // Resume and deadline refreshes share one guard. Navigation, a modal or a
  // newer payload can replace the timer without restarting the server delay.
  const refreshAt = currentUpdate ? undefined : loaded.refreshAt;
  const resumePending = useRef(false);
  useEffect(() => {
    if (
      navigation.state !== "idle" ||
      modal ||
      showingRecoveryCodes ||
      !(
        path === "/" ||
        path.startsWith("/account") ||
        path.startsWith("/dashboard")
      )
    ) {
      resumePending.current = false;
      return;
    }
    let timer: number | undefined;
    let requested = false;
    const revalidate = () => {
      // A timer or focus event can fire before React commits the pending state.
      if (document.visibilityState !== "visible") return;
      if (busy || writing || pendingRequests.current || requested) {
        // Another tab may have changed the session or permissions after the
        // in-flight read started. Coalesce resume events until it completes.
        resumePending.current = true;
        return;
      }
      resumePending.current = false;
      requested = true;
      void revalidator.revalidate();
    };
    const schedule = () => {
      if (refreshAt === undefined || document.visibilityState !== "visible")
        return;
      const remaining = refreshAt - performance.now();
      if (remaining <= 0) revalidate();
      else
        timer = window.setTimeout(
          schedule,
          Math.min(2147483647, Math.ceil(remaining)),
        );
    };
    const visibility = () => {
      window.clearTimeout(timer);
      revalidate();
    };
    if (!busy && !writing) {
      if (resumePending.current) revalidate();
      else schedule();
    }
    window.addEventListener("focus", revalidate);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", revalidate);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [
    path,
    navigation.state,
    busy,
    writing,
    revalidator,
    modal,
    showingRecoveryCodes,
    refreshAt,
  ]);

  const follow = useCallback(
    (target: string) => {
      const url = new URL(target, window.location.origin);
      if (documentNavigation(url)) window.location.assign(url.href);
      else return navigate(url.pathname + url.search, { replace: true });
    },
    [navigate],
  );
  useEffect(() => {
    document.title = t("Pero · {{0}}", {
      "0": t(
        path.startsWith("/dashboard")
          ? "管理控制台"
          : path.startsWith("/account")
            ? "个人中心"
            : "用户中心",
      ),
    });
  }, [path, locale]);
  function clearViewError() {
    if (payload?.data && "error" in payload.data && payload.data.error) {
      setPayload({
        ...payload,
        data: { ...payload.data, error: "" },
      } as ViewEnvelope);
    }
  }
  // Suspend passive reads through the write's own refresh or navigation. If
  // the write fails, the original deadline is still due when the last one ends.
  const mutate: Actions["mutate"] = async (...args) => {
    pendingRequests.current++;
    if (pendingRequests.current === 1) setWriting(true);
    try {
      await submit(...args);
    } finally {
      pendingRequests.current--;
      if (!pendingRequests.current) setWriting(false);
    }
  };
  const submit: Actions["mutate"] = async (
    endpoint,
    values = {},
    after,
    isCurrent,
  ) => {
    const sourceRoute = activeRoute.current;
    setNotice("");
    setPendingNotice(undefined);
    if (payload?.view === "ForgotPasswordView") {
      setPayload({
        ...payload,
        data: { ...payload.data, error: "", success: false },
      });
    } else {
      clearViewError();
    }
    let result;
    try {
      result = await request(
        endpoint,
        { ...values, csrf_token: csrfToken },
        {
          returnTo: /^\/(account|dashboard)(?:\/|\?|$)/.test(routeKey)
            ? routeKey
            : undefined,
        },
      );
    } catch (error) {
      if (activeRoute.current !== sourceRoute || isCurrent?.() === false)
        return;
      if (
        !isEnrollmentPath(endpoint) &&
        error instanceof RequestError &&
        error.code === "forbidden"
      ) {
        setModal(null);
        setPayload({ view: "ForbiddenView", data: { code: "forbidden" } });
      }
      throw error;
    }
    if (approvalScope) setApprovalRevision((revision) => revision + 1);
    if (layout && !result.view && !result.error) inboxChanged();
    if (activeRoute.current !== sourceRoute || isCurrent?.() === false) return;
    if (!result.view && result.redirect) {
      await follow(result.redirect);
      return;
    }
    if (
      !result.view &&
      result.data &&
      "secret" in result.data &&
      result.data.secret
    ) {
      const purpose = result.data.purpose;
      const labels =
        purpose === "invitation_activation"
          ? {
              label: "激活链接",
              title: "邀请激活链接",
              description:
                "链接只在签发时显示。请核验受邀人身份后私下发送链接。受邀人可在个人中心管理联系方式。",
            }
          : purpose === "mfa_recovery"
            ? {
                label: "临时恢复码",
                title: "临时恢复码",
                description:
                  "恢复码仅显示一次，15 分钟内有效。核验身份后私下交付本人；用户须先登录，再使用恢复码重新绑定验证器。",
              }
            : {
                label: "客户端密钥",
                title: "请保存客户端密钥",
                description: "密钥只在此时显示，请复制并妥善保存。",
              };
      setModal({
        kind: "secret",
        ...labels,
        secret: result.data.secret,
      });
      return;
    }
    if (result.view) {
      // A view response owns its feedback and latest state, including expired
      // MFA setup or recovery transitions. JSON action errors reject above.
      setModal(null);
      setPayload(result);
      return;
    }
    setModal(null);
    if (typeof after === "function") {
      await after();
      setPendingNotice({ sourceKey: sourceRoute.key, text: "操作已完成" });
    } else {
      if (!after) setNotice("操作已完成");
      await refresh();
      if (activeRoute.current === sourceRoute) after?.onRefreshed();
    }
  };
  function ask(
    title: Message,
    endpoint: string,
    values: Values = {},
    description: Message = "此操作会立即生效，请确认后继续。",
  ) {
    setModal({ kind: "confirm", title, endpoint, values, description });
  }
  function editor(
    title: Message,
    endpoint: string,
    fields: Field[],
    initial: Values = {},
    values: Values = {},
  ) {
    setModal({ kind: "editor", title, endpoint, fields, initial, values });
  }
  const actions = { mutate, ask, editor };
  let content: React.ReactNode;
  if (failure)
    content = (
      <AuthLayout>
        <Typography component="h1" variant="h3">
          {t("暂时无法访问")}
        </Typography>
        <Alert severity="error">{requestErrorText(failure)}</Alert>
        <Button sx={{ mt: 2 }} onClick={refresh} startIcon={<RefreshRounded />}>
          {t("重新加载")}
        </Button>
      </AuthLayout>
    );
  else if (payload)
    content = (
      <PageContent
        key={`${payload.view === "AdmissionView" ? "" : routeKey}:${payload.view}:${layout?.inbox_scope ?? layout?.user_username ?? ""}`}
        page={payload}
        actions={actions}
        follow={follow}
        approvalQueue={approvalQueue}
      />
    );
  content = (
    <Box
      inert={
        navigation.state !== "idle" &&
        !(
          payload?.view === "AdmissionView" &&
          payload.data.portal_version === 1 &&
          path === "/account/applications" &&
          navigation.location.pathname === path &&
          searchOnly(location.search, navigation.location.search)
        )
      }
      aria-busy={busy}
      onChangeCapture={clearViewError}
    >
      {content}
    </Box>
  );
  const authenticationStep =
    payload?.view === "SecurityView" &&
    isStandaloneSecurity(path, payload.data);
  const managed =
    !!layout &&
    !authenticationStep &&
    (path.startsWith("/dashboard") ||
      payload?.view === "SecurityView" ||
      (path.startsWith("/account") && !path.endsWith("/login")));
  return (
    <>
      <ScrollRestoration />
      {showProgress && <InitialLoading />}
      {managed ? (
        <Layout
          layout={layout ?? undefined}
          inboxScope={csrfToken}
          approvals={approvals}
          onLogout={() =>
            ask(
              "退出登录",
              "/account/logout",
              {},
              "退出当前账户并撤销当前登录会话。",
            )
          }
        >
          {content}
        </Layout>
      ) : (
        <>{content}</>
      )}
      <Snackbar
        open={!!notice}
        autoHideDuration={4000}
        onClose={() => setNotice("")}
      >
        <Alert severity="success" onClose={() => setNotice("")}>
          {t(notice)}
        </Alert>
      </Snackbar>
      {modal && (
        <ActionDialog
          key={
            modal.kind === "secret" ? modal.kind : modal.kind + modal.endpoint
          }
          modal={modal}
          open={!!modalState?.open}
          onExited={() =>
            setModalState((current) => (current?.open ? current : undefined))
          }
          mutate={mutate}
          onClose={() => {
            setModal(null);
            if (modal.kind === "secret") refresh();
          }}
        />
      )}
    </>
  );
}
