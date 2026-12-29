import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  Menu,
  MenuItem,
  Stack,
  Step,
  StepLabel,
  Stepper,
  TextField,
  Typography,
} from "@mui/material";
import AddRounded from "@mui/icons-material/AddRounded";
import CheckCircleOutlineRounded from "@mui/icons-material/CheckCircleOutlineRounded";
import EditOutlined from "@mui/icons-material/EditOutlined";
import ExpandLessRounded from "@mui/icons-material/ExpandLessRounded";
import ExpandMoreRounded from "@mui/icons-material/ExpandMoreRounded";
import FingerprintOutlined from "@mui/icons-material/FingerprintOutlined";
import KeyOutlined from "@mui/icons-material/KeyOutlined";
import MoreHorizRounded from "@mui/icons-material/MoreHorizRounded";
import { date, errorText, request, RequestError } from "./api";
import { deviceName } from "./components/device-name";
import { Label } from "./components/label";
import type { Values, ViewDataMap } from "./contracts";
import { t } from "./i18n";
import { Panel, type Actions } from "./shared";
import { useAction } from "./use-action";

const path = "/account/passkeys";
const passkeyLimit = 10;
const supported =
  window.isSecureContext &&
  typeof PublicKeyCredential !== "undefined" &&
  typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function" &&
  typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function" &&
  typeof PublicKeyCredential.prototype.toJSON === "function";

type Passkey = NonNullable<ViewDataMap["SecurityView"]["passkeys"]>[number];
const steps = {
  prepare: "准备创建通行密钥",
  verify: "等待设备验证",
  save: "完成添加",
};
type RegistrationStep = keyof typeof steps | "done";

function suggestedName(keys: Passkey[]) {
  // Use only recognized labels, never persist a raw user agent.
  const device = deviceName(navigator.userAgent, "");
  const names = new Set(keys.map((key) => key.name));
  for (let n = 1; ; n++) {
    const name = device
      ? n === 1
        ? device
        : `${device} (${n})`
      : t("通行密钥 {{0}}", { "0": n });
    if (!names.has(name)) return name;
  }
}

function usePasskey(mutate: Actions["mutate"]) {
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const { run, ...status } = useAction();

  function start(
    values: Values,
    onRegistrationStep?: (step: RegistrationStep) => void,
    reauth?: { code: string; onFinish: () => void },
  ) {
    return run(async () => {
      const register = !!onRegistrationStep;
      const endpoint = reauth ? "/account/reauth/passkey" : "/sso/passkey";
      const { signal } = (controller.current = new AbortController());
      const challenge = await request(
        register ? path : `${endpoint}/start`,
        values,
        { signal },
      ).catch((error: unknown) => {
        if (signal.aborted) return;
        throw error;
      });
      if (!challenge || signal.aborted) return;
      if (!challenge.view && challenge.redirect) {
        window.location.assign(challenge.redirect);
        return;
      }
      if (
        challenge.view ||
        !challenge.data?.publicKey ||
        !challenge.data.ceremony_id
      )
        throw new RequestError("passkey_failed");
      const { publicKey, ceremony_id } = challenge.data;
      onRegistrationStep?.("verify");
      let credential: Credential | null;
      try {
        credential = register
          ? await navigator.credentials.create({
              publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(
                publicKey as PublicKeyCredentialCreationOptionsJSON,
              ),
              signal,
            })
          : await navigator.credentials.get({
              publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(
                publicKey as PublicKeyCredentialRequestOptionsJSON,
              ),
              signal,
            });
      } catch (error) {
        if (signal.aborted) return;
        if (error instanceof DOMException) {
          if (error.name === "NotAllowedError" || error.name === "AbortError")
            throw new RequestError("passkey_cancelled");
          if (register && error.name === "InvalidStateError")
            throw new RequestError("passkey_already_registered");
        }
        throw new RequestError("passkey_failed");
      }
      if (signal.aborted) return;
      if (!credential) throw new RequestError("passkey_cancelled");
      onRegistrationStep?.("save");
      reauth?.onFinish();
      await mutate(
        register ? path : `${endpoint}/finish`,
        {
          ...(reauth ? { code: reauth.code } : { action: "finish" }),
          ceremony_id,
          credential: JSON.stringify(credential),
        },
        onRegistrationStep && { onRefreshed: () => onRegistrationStep("done") },
      );
    });
  }
  return { ...status, start, cancel: () => controller.current?.abort() };
}

export function PasskeyReauth({
  data,
  mutate,
  disabled,
  onBusyChange,
}: {
  data: ViewDataMap["SecurityView"];
  mutate: Actions["mutate"];
  disabled: boolean;
  onBusyChange: (busy: boolean) => void;
}) {
  const { busy, start, cancel, error, errorCode } = usePasskey(mutate);
  const [finishing, setFinishing] = useState(false);
  const code = useRef<HTMLInputElement>(null);
  const [otp, setOtp] = useState("");
  const trigger = useRef<HTMLButtonElement>(null);
  const restart = useRef<HTMLButtonElement>(null);
  // Another tab can rotate the session while this page or the authenticator
  // is open. Retrying with the same CSRF token cannot recover that session.
  const expired =
    errorCode === "mfa_challenge_expired" ||
    errorCode === "invalid_csrf" ||
    errorCode === "unauthorized" ||
    errorCode === "401";
  if (!supported) return null;
  return (
    <Stack
      component="form"
      spacing={1.5}
      sx={{ mb: 3 }}
      onSubmit={async (event) => {
        event.preventDefault();
        if (disabled || busy || expired) return;
        onBusyChange(true);
        try {
          await start(
            {
              csrf_token: data.csrf_token,
              redirect: data.redirect,
              mfa_challenge: data.mfa_verification?.token,
            },
            undefined,
            {
              code: otp,
              onFinish: () => setFinishing(true),
            },
          );
        } finally {
          setOtp("");
          onBusyChange(false);
          setFinishing(false);
          requestAnimationFrame(() =>
            (restart.current ?? code.current ?? trigger.current)?.focus(),
          );
        }
      }}
    >
      {data.reauth_mfa_required && (
        <TextField
          name="passkey_code"
          inputRef={code}
          required
          autoComplete="one-time-code"
          value={otp}
          onChange={(event) => setOtp(event.target.value)}
          label={t("验证器验证码（通行密钥验证）")}
          disabled={disabled || busy || expired}
        />
      )}
      {expired ? (
        <Button
          ref={restart}
          type="button"
          onClick={() => window.location.reload()}
        >
          {t("重新发起验证")}
        </Button>
      ) : (
        <Button
          ref={trigger}
          type="submit"
          disabled={disabled || busy}
          variant="outlined"
          startIcon={<FingerprintOutlined />}
          sx={{ minHeight: 44 }}
        >
          {t("使用通行密钥验证")}
        </Button>
      )}
      {busy && !finishing && (
        <Button type="button" onClick={cancel}>
          {t("取消验证")}
        </Button>
      )}
      {error && <Alert severity="error">{error}</Alert>}
    </Stack>
  );
}

export function PasskeyLogin({
  values,
  mutate,
  disabled,
}: {
  values: Values;
  mutate: Actions["mutate"];
  disabled: boolean;
}) {
  const { busy, error, start } = usePasskey(mutate);
  if (!supported) return null;
  return (
    <Stack sx={{ mt: 1.5, gap: 1 }}>
      <Button
        variant="outlined"
        startIcon={<FingerprintOutlined />}
        sx={{ minHeight: 44 }}
        disabled={busy || disabled}
        onClick={() => start(values)}
      >
        {t("使用通行密钥登录")}
      </Button>
      {error && <Alert severity="error">{error}</Alert>}
    </Stack>
  );
}

function PasskeyRow({
  item,
  onRename,
  onRemove,
}: {
  item: Passkey;
  onRename: () => void;
  onRemove?: () => void;
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  return (
    <div className="security-row">
      <span className="icon-tile">
        <KeyOutlined />
      </span>
      <Stack sx={{ flex: 1, minWidth: 0 }}>
        <Typography variant="subtitle2">{item.name}</Typography>
        <Typography variant="caption" color="text.secondary">
          {item.last_used_at
            ? t("最近使用 {{0}}", { "0": date(item.last_used_at) })
            : t("添加于 {{0}}", { "0": date(item.created_at) })}
        </Typography>
      </Stack>
      <IconButton
        aria-label={t("管理{{0}}", { "0": item.name })}
        aria-haspopup="menu"
        aria-expanded={!!anchor}
        onClick={(event) => setAnchor(event.currentTarget)}
      >
        <MoreHorizRounded />
      </IconButton>
      <Menu anchorEl={anchor} open={!!anchor} onClose={() => setAnchor(null)}>
        <MenuItem
          onClick={() => {
            setAnchor(null);
            onRename();
          }}
        >
          {t("重命名")}
        </MenuItem>
        <MenuItem
          disabled={!onRemove}
          sx={{ color: "error.main" }}
          onClick={() => {
            setAnchor(null);
            onRemove?.();
          }}
        >
          {t("移除")}
        </MenuItem>
      </Menu>
    </div>
  );
}

function PasskeyIntro({ children }: { children: React.ReactNode }) {
  const [expanded, setExpanded] = useState(false);
  return (
    <Stack direction="row" spacing={1.5}>
      <span className="icon-tile">
        <FingerprintOutlined />
      </span>
      <Stack sx={{ minWidth: 0, maxWidth: 640 }}>
        <Typography variant="subtitle2">
          {t("使用指纹、面容或设备 PIN 快速登录。")}
        </Typography>
        <Typography variant="body2" color="text.secondary">
          {t("无需输入密码。私钥由你的设备或密码管理器保管。")}
        </Typography>
        <Stack direction="row" sx={{ flexWrap: "wrap", gap: 1, mt: 2 }}>
          {children}
          <Button
            aria-expanded={expanded}
            aria-controls="passkey-help"
            onClick={() => setExpanded(!expanded)}
            endIcon={expanded ? <ExpandLessRounded /> : <ExpandMoreRounded />}
          >
            {t(expanded ? "收起说明" : "了解更多")}
          </Button>
        </Stack>
        <Typography
          id="passkey-help"
          hidden={!expanded}
          variant="body2"
          color="text.secondary"
          sx={{ mt: 1 }}
        >
          {t(
            "请在自己的设备上添加通行密钥。根据系统提示，你也可以用手机扫码或使用安全密钥。添加后，原有双重验证要求保持不变。",
          )}
        </Typography>
      </Stack>
    </Stack>
  );
}

function PasskeyNotice({ code }: { code: string }) {
  return (
    <Alert severity="info" sx={{ mt: 1.5 }}>
      {errorText(code)}
      {code === "passkey_backup_required" && (
        <Stack direction="row" sx={{ flexWrap: "wrap", gap: 1, mt: 1 }}>
          <Button size="small" component={Link} to="/account/change-password">
            {t("设置本地密码")}
          </Button>
          <Button size="small" component={Link} to="/account/identities">
            {t("绑定账号")}
          </Button>
        </Stack>
      )}
    </Alert>
  );
}

function RegistrationDialog({
  name,
  step,
  action,
  onClose,
  onRename,
  onRetry,
}: {
  name: string;
  step: RegistrationStep;
  action: ReturnType<typeof usePasskey>;
  onClose: () => void;
  onRename?: () => void;
  onRetry?: () => void;
}) {
  const { busy, error, errorCode } = action;
  const saving = busy && step === "save";
  const done = step === "done";
  const Icon = done ? CheckCircleOutlineRounded : FingerprintOutlined;
  const blocked =
    errorCode === "passkey_backup_required" ||
    errorCode === "passkey_limit" ||
    errorCode === "passkey_disabled";
  return (
    <Dialog
      open
      maxWidth="xs"
      fullWidth
      aria-labelledby="passkey-title"
      onClose={saving ? undefined : onClose}
    >
      <DialogTitle
        id="passkey-title"
        sx={{ textAlign: "center" }}
        aria-live="polite"
      >
        <Icon
          color={done ? "success" : "primary"}
          sx={{ display: "block", mx: "auto", mb: 1, fontSize: 44 }}
        />
        {t(done ? "通行密钥添加成功" : error ? "未完成添加" : "创建通行密钥")}
      </DialogTitle>
      <DialogContent>
        {done ? (
          <Stack spacing={2} sx={{ textAlign: "center" }}>
            <Typography color="text.secondary" variant="body2">
              {t("下次可选择「使用通行密钥登录」。")}
            </Typography>
            <Stack
              direction="row"
              sx={{
                alignItems: "center",
                bgcolor: "action.hover",
                p: 1.5,
                borderRadius: 1,
                gap: 1,
              }}
            >
              <KeyOutlined color="action" />
              <Typography
                variant="subtitle2"
                sx={{ flex: 1, textAlign: "left" }}
              >
                {name}
              </Typography>
              {onRename && (
                <IconButton aria-label={t("重命名")} onClick={onRename}>
                  <EditOutlined fontSize="small" />
                </IconButton>
              )}
            </Stack>
            <Typography variant="caption" color="text.secondary">
              {t("已自动命名，你可以随时在列表中修改。")}
            </Typography>
          </Stack>
        ) : blocked ? (
          <PasskeyNotice code={errorCode} />
        ) : error ? (
          <Alert
            severity={errorCode === "passkey_cancelled" ? "info" : "error"}
          >
            {errorCode === "passkey_cancelled"
              ? t("已取消或超时，你可以随时重新添加。")
              : errorCode === "passkey_failed" ||
                  errorCode === "invalid_credentials"
                ? t("无法添加通行密钥，请重试或选择其他验证方式。")
                : error}
          </Alert>
        ) : (
          <Stack spacing={2} sx={{ alignItems: "center" }}>
            <Typography
              color="text.secondary"
              variant="body2"
              align="center"
              role="status"
            >
              {t(
                saving
                  ? "正在保存通行密钥，请稍候。"
                  : "请按照浏览器或设备的提示，使用指纹、面容、设备 PIN 或安全密钥完成验证。",
              )}
            </Typography>
            <Stepper
              orientation="vertical"
              activeStep={Object.keys(steps).indexOf(step)}
            >
              {Object.entries(steps).map(([id, label]) => (
                <Step key={id} aria-current={id === step ? "step" : undefined}>
                  <StepLabel>{t(label)}</StepLabel>
                </Step>
              ))}
            </Stepper>
          </Stack>
        )}
      </DialogContent>
      <DialogActions sx={{ justifyContent: "center", flexWrap: "wrap" }}>
        {done ? (
          <Button variant="contained" onClick={onClose}>
            {t("完成")}
          </Button>
        ) : (
          <>
            <Button color="inherit" disabled={saving} onClick={onClose}>
              {t(error ? "关闭窗口" : "取消")}
            </Button>
            {errorCode === "reauth_required" ? (
              <Button
                variant="contained"
                component={Link}
                to="/account/reauth?redirect=%2Faccount%2Fsecurity"
              >
                {t("重新验证身份")}
              </Button>
            ) : (
              error &&
              !blocked &&
              onRetry && (
                <Button variant="contained" onClick={onRetry}>
                  {t("重新添加")}
                </Button>
              )
            )}
          </>
        )}
      </DialogActions>
    </Dialog>
  );
}

export function Passkeys({
  data,
  mutate,
  ask,
  editor,
}: { data: ViewDataMap["SecurityView"] } & Actions) {
  const action = usePasskey(mutate);
  const addRef = useRef<HTMLButtonElement>(null);
  const titleRef = useRef<HTMLSpanElement>(null);
  const [attempt, setAttempt] = useState<{
    name: string;
    previous: Passkey[];
    step: RegistrationStep;
  }>();
  const restoreFocus = useRef<"add" | "title" | null>(null);
  useEffect(() => {
    if (!restoreFocus.current || attempt || action.busy) return;
    const target = restoreFocus.current === "add" ? addRef.current : null;
    restoreFocus.current = null;
    (target ?? titleRef.current)?.focus();
  }, [attempt, action.busy]);
  const keys = data.passkeys ?? [];
  if (!data.passkey_enabled && !keys.length) return null;
  const hasBackup = data.has_password || data.readiness.oidc;
  const blocked = !data.passkey_enabled
    ? "passkey_disabled"
    : !supported
      ? "passkey_unsupported"
      : !hasBackup
        ? "passkey_backup_required"
        : keys.length >= passkeyLimit
          ? "passkey_limit"
          : undefined;
  function add() {
    const name = suggestedName(keys);
    const update = (step: RegistrationStep) =>
      setAttempt({ name, previous: keys, step });
    update("prepare");
    action.start(
      { action: "start", csrf_token: data.csrf_token, name },
      update,
    );
  }
  function close() {
    action.cancel();
    // Revalidation may finish before React commits the refreshed list. Avoid
    // focusing a trigger that the first or last registration will remove.
    restoreFocus.current =
      attempt?.step === "done" &&
      (!attempt.previous.length || attempt.previous.length + 1 >= passkeyLimit)
        ? "title"
        : "add";
    setAttempt(undefined);
  }
  function rename(key: Passkey) {
    editor(
      "重命名",
      path,
      [
        {
          name: "name",
          label: "密钥名称",
          required: true,
          validate: (value) => {
            const name = String(value ?? "").trim();
            if (!name || [...name].length > 64 || /\p{Cc}/u.test(name))
              return "请输入 1 至 64 个字符的密钥名称。";
          },
        },
      ],
      { name: key.name },
      { action: "rename", id: key.id },
    );
  }
  const addButton = !blocked && (
    <Button
      variant="contained"
      startIcon={<AddRounded />}
      ref={addRef}
      disabled={action.busy}
      onClick={add}
    >
      {t("添加通行密钥")}
    </Button>
  );
  // Finish returns no ID. Only offer a shortcut for an unambiguous new row.
  const added = keys.filter(
    (key) =>
      key.name === attempt?.name &&
      !attempt.previous.some((old) => old.id === key.id),
  );
  return (
    <Panel
      title={
        <>
          <span tabIndex={-1} ref={titleRef}>
            {t("通行密钥")}
          </span>
          {keys.length > 0 && <Label sx={{ ml: 1 }}>{keys.length}</Label>}
        </>
      }
      description={
        keys.length ? t("使用指纹、面容或设备 PIN 快速登录。") : undefined
      }
      action={keys.length ? addButton : undefined}
    >
      {!keys.length && <PasskeyIntro>{addButton}</PasskeyIntro>}
      {keys.map((key) => (
        <PasskeyRow
          key={key.id}
          item={key}
          onRename={() => rename(key)}
          onRemove={
            hasBackup || keys.length > 1
              ? () =>
                  ask(
                    "移除通行密钥",
                    path,
                    { action: "remove", id: key.id },
                    "移除后所有设备都会退出登录，请确认你可以使用其他方式登录。",
                  )
              : undefined
          }
        />
      ))}
      {blocked && <PasskeyNotice code={blocked} />}
      {attempt && (
        <RegistrationDialog
          name={attempt.name}
          step={attempt.step}
          action={action}
          onClose={close}
          onRetry={blocked ? undefined : add}
          onRename={
            added.length === 1
              ? () => {
                  setAttempt(undefined);
                  rename(added[0]);
                }
              : undefined
          }
        />
      )}
    </Panel>
  );
}
