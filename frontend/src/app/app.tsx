import RefreshRounded from "@mui/icons-material/RefreshRounded";
import {
  Alert,
  Button,
  Typography,
  Box,
  LinearProgress,
  Snackbar,
} from "@mui/material";
import {
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  ScrollRestoration,
  useLoaderData,
  useLocation,
  useNavigate,
  useNavigation,
  useRevalidator,
} from "react-router-dom";
import { request, RequestError, requestErrorText } from "@/api/client";
import type { ViewEnvelope } from "@/api/contracts";
import { AuthLayout } from "@/components/auth-layout";
import { usePendingApprovals } from "@/features/access/pending-approvals";
import { isStandaloneSecurity } from "@/features/account/security-mode";
import { searchOnly } from "@/features/applications/portal-refresh";
import { inboxChanged } from "@/features/messaging/use-inbox-summary";
import { t, useLocale } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { canReviewAppRequests } from "@/shared/permissions";
import { secretModal, type ActionModal } from "./action-modal";
import { isEnrollmentPath, documentNavigation } from "./navigation";
import { PageContent } from "./page-content";
import { loaderSequence, type pageLoader } from "./page-loader";
import { ActionDialog, Layout } from "./page-modules";
import { usePageRefresh } from "./use-page-refresh";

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

// An older open tab can outlive a deployment's hashed assets. A document
// refresh is user-initiated and never resubmits the previous action.
export function PageFailure({
  failure,
  retry,
}: { failure?: unknown; retry?: () => void } = {}) {
  useLocale();
  return (
    <AuthLayout>
      <Typography component="h1" variant="h3">
        {t("暂时无法访问")}
      </Typography>
      <Alert severity="error">{requestErrorText(failure)}</Alert>
      <Button
        sx={{ mt: 2 }}
        onClick={retry ?? (() => window.location.reload())}
        startIcon={<RefreshRounded />}
      >
        {t("重新加载")}
      </Button>
    </AuthLayout>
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
  // Release one-time secrets and recovery data when their route is replaced.
  useEffect(() => {
    setModalState((current) =>
      current?.route === activeRoute.current ? current : undefined,
    );
    setUpdated((current) =>
      current?.route === activeRoute.current &&
      current.sequence >= loaded.sequence
        ? current
        : undefined,
    );
  }, [location.key, loaded.sequence]);
  const modal =
    modalState?.route === activeRoute.current ? modalState.value : null;
  const setModal = useCallback((value: ActionModal | null) => {
    if (value) setModalState({ route: activeRoute.current, value, open: true });
    else setModalState((current) => current && { ...current, open: false });
  }, []);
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
  const setPayload = useCallback(
    (next: ViewEnvelope) =>
      setUpdated({
        sequence: loaderSequence,
        route: activeRoute.current,
        payload: next,
      }),
    [],
  );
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
    layout.inbox_scope &&
    access &&
    canReviewAppRequests(layout)
      ? [layout.inbox_scope, access.super_admin, access.revision].join(":")
      : undefined;
  const [approvalRevision, setApprovalRevision] = useState(0);
  const pageApprovals =
    payload?.view === "DashboardOverviewView" ||
    payload?.view === "ApprovalQueueView"
      ? payload.data
      : undefined;
  const approvalQueue = usePendingApprovals(
    approvalScope,
    csrfToken,
    approvalRevision,
    pageApprovals,
    !!modal,
  );
  const approvals = approvalQueue?.approvals;
  const showingRecoveryCodes =
    payload?.view === "SecurityView" && payload.data.codes.length > 0;
  const refresh = usePageRefresh({
    sequence: loaded.sequence,
    enabled:
      navigation.state === "idle" &&
      !modal &&
      !showingRecoveryCodes &&
      (path === "/" ||
        path.startsWith("/account") ||
        path.startsWith("/dashboard")),
    busy,
    writing,
    pendingRequests,
    refresh: revalidator.revalidate,
    refreshAt: currentUpdate ? undefined : loaded.refreshAt,
  });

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
  const clearViewError = useCallback(() => {
    if (payload?.data && "error" in payload.data && payload.data.error) {
      setPayload({
        ...payload,
        data: { ...payload.data, error: "" },
      } as ViewEnvelope);
    }
  }, [payload, setPayload]);
  const submit = useCallback<Actions["mutate"]>(
    async (endpoint, values = {}, after, isCurrent) => {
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
      const local = typeof after === "object" && "refreshOnly" in after;
      if (!local && !result.view && !result.error) {
        if (approvalScope) setApprovalRevision((revision) => revision + 1);
        if (layout) inboxChanged();
      }
      if (activeRoute.current !== sourceRoute || isCurrent?.() === false)
        return;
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
        setModal(secretModal(result.data.purpose, result.data.secret));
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
      } else if (after && "onRefreshed" in after) {
        await refresh();
        if (activeRoute.current === sourceRoute) after.onRefreshed();
      } else {
        setNotice("操作已完成");
        if (typeof after?.refreshOnly === "function") after.refreshOnly();
        else await refresh();
      }
    },
    [
      payload,
      routeKey,
      csrfToken,
      approvalScope,
      layout,
      follow,
      refresh,
      clearViewError,
      setPayload,
      setModal,
    ],
  );

  // Opening a dialog, updating the progress bar or closing a notification
  // should not rebuild every form and table on the current page.
  const actions = useMemo<Actions>(
    () => ({
      // Suspend passive reads through the write's own refresh or navigation. If
      // the write fails, the original deadline is still due when the last one ends.
      async mutate(...args) {
        pendingRequests.current++;
        if (pendingRequests.current === 1) setWriting(true);
        try {
          await submit(...args);
        } finally {
          pendingRequests.current--;
          if (!pendingRequests.current) setWriting(false);
        }
      },

      ask(
        title,
        endpoint,
        values = {},
        description = "此操作会立即生效，请确认后继续。",
        after,
      ) {
        setModal({
          kind: "confirm",
          title,
          endpoint,
          values,
          description,
          after,
        });
      },
      editor(title, endpoint, fields, initial = {}, values = {}) {
        setModal({ kind: "editor", title, endpoint, fields, initial, values });
      },
    }),
    [submit, setModal],
  );
  // Catalogue filters and lifecycle group searches change the query in place.
  // Keep drafts scoped to their route and signed-in account.
  const pageKey =
    payload?.view === "AdmissionView" || payload?.view === "UserLifecycleView"
      ? path
      : routeKey;
  let content: React.ReactNode;
  if (failure) content = <PageFailure failure={failure} retry={refresh} />;
  else if (payload)
    content = (
      <Suspense fallback={<InitialLoading />}>
        <PageContent
          key={`${pageKey}:${payload.view}:${layout?.inbox_scope ?? ""}`}
          page={payload}
          actions={actions}
          follow={follow}
          approvalQueue={
            payload.view === "DashboardOverviewView" ||
            payload.view === "AppListView" ||
            payload.view === "AppDetailView"
              ? approvalQueue
              : undefined
          }
        />
      </Suspense>
    );
  content = (
    <Box
      inert={
        navigation.state !== "idle" &&
        !(
          payload?.view === "AdmissionView" &&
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
        <Suspense fallback={<InitialLoading />}>
          <Layout
            layout={layout ?? undefined}
            inboxScope={csrfToken}
            approvals={approvals}
            onLogout={() =>
              actions.ask(
                "退出登录",
                "/account/logout",
                {},
                "退出当前账户并撤销当前登录会话。",
              )
            }
          >
            {content}
          </Layout>
        </Suspense>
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
        <Suspense fallback={<InitialLoading />}>
          <ActionDialog
            key={
              modal.kind === "secret" ? modal.kind : modal.kind + modal.endpoint
            }
            modal={modal}
            open={!!modalState?.open}
            onExited={() =>
              setModalState((current) => (current?.open ? current : undefined))
            }
            mutate={actions.mutate}
            onClose={() => {
              setModal(null);
              if (modal.kind === "secret") refresh();
            }}
          />
        </Suspense>
      )}
    </>
  );
}
