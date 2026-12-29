import ExpandMoreRounded from "@mui/icons-material/ExpandMoreRounded";
import SearchRounded from "@mui/icons-material/SearchRounded";
import Visibility from "@mui/icons-material/Visibility";
import VisibilityOff from "@mui/icons-material/VisibilityOff";
import {
  Accordion,
  AccordionSummary,
  AccordionDetails,
  Alert,
  FormHelperText,
  Typography,
  Box,
  Button,
  Checkbox,
  FormControlLabel,
  IconButton,
  InputAdornment,
  MenuItem,
  Link,
  Stack,
  TextField,
} from "@mui/material";
import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { errorText, RequestError, requestErrorText, type Values } from "./api";
import {
  createPhoneDraft,
  PhoneNumberField,
  phoneInputError,
  phoneSubmissionValue,
  type PhoneNumberDraft,
  type PhoneNumberMode,
} from "./components/phone-number-field";
import type { ClientSummary, PortalCategory } from "./contracts";
import { t, useLocale, type Message } from "./i18n";

export type FieldOptions = (string[] | [string, Message, boolean?])[];

export interface Field {
  name: string;
  label: Message;
  type?: string;
  required?: boolean;
  disabled?: boolean;
  autoComplete?: string;
  phoneMode?: PhoneNumberMode;
  /** Static options, or options derived from the current form values. */
  options?: FieldOptions | ((values: Values) => FieldOptions);
  hint?: string;
  multiline?: boolean;
  default?: string | boolean | number;
  advanced?: boolean;
  presetAdvanced?: boolean;
  /** Render the field only while the predicate matches the current values. */
  visibleWhen?: (values: Values) => boolean;
  /** A field can become required only in some modes. */
  requiredWhen?: (values: Values) => boolean;
  /** Clear this field when any of the listed inputs changes. */
  clearOnChange?: string[];
  /** A field can be shown but read-only in some modes. */
  disabledWhen?: (values: Values) => boolean;
  /** Inline validation; return a source message to block submission. */
  validate?: (value: Values[string], values: Values) => Message | undefined;
  /** Groups related fields under a section label. */
  group?: string;
  /** Long values such as URLs or descriptions span the whole row. */
  span?: "full";
  placeholder?: string;
  labelAction?: React.ReactNode;
  min?: number;
  max?: number;
  step?: number;
  /** Non-input guidance rendered as an alert. */
  severity?: "info" | "success" | "warning";
}
export interface FormPreset {
  id: string;
  label: string;
  values: Values;
  documentationUrl: string;
  parameter?: {
    label: string;
    hint: string;
    pattern: RegExp;
    invalid: string;
    values: (input: string) => Values;
  };
}

export const usernameField: Field = {
  name: "username",
  label: "用户名",
  required: true,
  autoComplete: "username",
  hint: "使用 3–64 个字符，可包含英文字母、数字、下划线和连字符。",
  validate: (value) => {
    const username = String(value ?? "").trim();
    if (/[^a-zA-Z0-9_-]/.test(username))
      return () => errorText("username_chars_invalid");
    if (username.length < 3 || username.length > 64)
      return () => errorText("username_length_invalid");
  },
};

export const exactUsernameField: Field = {
  ...usernameField,
  label: "完整用户名",
  autoComplete: "off",
  hint: undefined,
};

export const accessDeadline: Field = {
  name: "expires_at",
  label: "截止时间（本地时间）",
  type: "datetime-local",
  hint: "留空表示永久有效",
};
export const changeReason: Field = {
  name: "reason",
  label: "备注（选填）",
};

function optionsOf(field: Field, values: Values) {
  if (!field.options) return [];
  return typeof field.options === "function"
    ? field.options(values)
    : field.options;
}

type FieldInput = Values[string] | PhoneNumberDraft;

function isPhoneDraft(input: FieldInput): input is PhoneNumberDraft {
  return input !== null && typeof input === "object";
}

function isEmpty(value: Values[string]) {
  return value === undefined || value === null || String(value).trim() === "";
}

export function FieldsForm({
  fields,
  filters = false,
  presets,
  initial = {},
  submit,
  label = t("保存更改"),
  footer,
  fullWidthSubmit = false,
  onBusyChange,
  submitSize = "large",
  onCancel,
  serverError = "",
  errorScope,
  disabled = false,
  submitColor = "primary",
}: {
  fields: Field[];
  filters?: boolean;
  presets?: FormPreset[];
  initial?: Values;
  submit: (values: Values) => Promise<void>;
  label?: string;
  footer?: React.ReactNode;
  fullWidthSubmit?: boolean;
  onBusyChange?: (busy: boolean) => void;
  submitSize?: "small" | "medium" | "large";
  onCancel?: () => void;
  serverError?: string;
  errorScope?: string;
  disabled?: boolean;
  submitColor?: "primary" | "warning" | "error" | "inherit";
}) {
  useLocale();
  const formId = useId();
  const formRef = useRef<HTMLFormElement>(null);
  const [inputs, setInputs] = useState<Record<string, FieldInput>>(() =>
    Object.fromEntries(
      fields
        .filter((field) => field.type !== "notice")
        .map((f) => {
          const value =
            f.options && !initial[f.name]
              ? (f.default ?? "")
              : Object.hasOwn(initial, f.name)
                ? f.type === "checkbox"
                  ? Boolean(initial[f.name])
                  : (initial[f.name] ?? "")
                : (f.default ?? (f.type === "checkbox" ? false : ""));
          return [
            f.name,
            f.type === "tel"
              ? createPhoneDraft(String(value), f.phoneMode)
              : value,
          ];
        }),
    ),
  );
  const values = useMemo<Values>(
    () =>
      Object.fromEntries(
        Object.entries(inputs).map(([name, input]) => [
          name,
          isPhoneDraft(input) ? phoneSubmissionValue(input) : input,
        ]),
      ),
    [inputs],
  );
  const [presetId, setPresetId] = useState("");
  const [presetParameter, setPresetParameter] = useState("");
  const selectedPreset = presets?.find((preset) => preset.id === presetId);
  const parameter = selectedPreset?.parameter;
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [submittingState, setBusy] = useState(false),
    [error, setError] = useState<{ value: Message | Error }>(),
    [fieldErrors, setFieldErrors] = useState<Record<string, Message>>({}),
    [visible, setVisible] = useState<Record<string, boolean>>({});
  const busy = submittingState || disabled;
  const submitting = useRef(false);
  const errorRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    setError(
      serverError ? { value: new RequestError(serverError) } : undefined,
    );
  }, [serverError, errorScope]);
  useEffect(() => {
    if (errorScope !== undefined) setFieldErrors({});
  }, [errorScope]);
  useEffect(() => {
    if (error) errorRef.current?.focus();
  }, [error]);

  const visibleFields = useMemo(
    () =>
      fields.filter((field) => !field.visibleWhen || field.visibleWhen(values)),
    [fields, values],
  );
  const isAdvanced = (field: Field) =>
    field.advanced || (selectedPreset && field.presetAdvanced);
  const mainFields = visibleFields.filter((field) => !isAdvanced(field));
  const advancedFields = visibleFields.filter(isAdvanced);

  const isRequired = (field: Field) =>
    field.requiredWhen ? field.requiredWhen(values) : Boolean(field.required);
  const isDisabled = (field: Field) =>
    busy || field.disabled || Boolean(field.disabledWhen?.(values));
  function validateField(field: Field) {
    if (field.type === "notice") return "";
    // A partially entered date also reads as "", which would grant permanent access.
    if (field.type === "datetime-local") {
      const control = formRef.current?.elements.namedItem(field.name);
      if (control instanceof HTMLInputElement && control.validity.badInput)
        return "请填写完整有效的日期和时间。";
    }
    const value = values[field.name];
    const input = inputs[field.name];
    if (value === null && isPhoneDraft(input)) return phoneInputError(input);
    if (isRequired(field) && field.type !== "checkbox" && isEmpty(value))
      return "此字段为必填项";
    return field.validate?.(value, values) ?? "";
  }

  function clearFieldError(name: string) {
    setFieldErrors((current) => {
      if (!current[name]) return current;
      const next = { ...current };
      delete next[name];
      return next;
    });
  }

  function focusField(name: string) {
    window.requestAnimationFrame(() => {
      const element = formRef.current?.querySelector<HTMLElement>(
        `[name="${name}"]`,
      );
      element?.scrollIntoView({ block: "center", behavior: "smooth" });
      element?.focus({ preventScroll: true });
    });
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (submitting.current || disabled) return;
    const nextErrors: Record<string, Message> = {};
    if (parameter && values.enabled && !parameter.pattern.test(presetParameter))
      nextErrors.presetParameter = parameter.invalid;
    for (const field of visibleFields) {
      const message = validateField(field);
      if (message) nextErrors[field.name] = message;
    }
    setFieldErrors(nextErrors);
    const firstInvalid = Object.keys(nextErrors)[0];
    if (firstInvalid) {
      if (advancedFields.some((field) => field.name === firstInvalid))
        setAdvancedOpen(true);
      setError({ value: nextErrors[firstInvalid] });
      focusField(firstInvalid);
      return;
    }
    submitting.current = true;
    setBusy(true);
    onBusyChange?.(true);
    setError(undefined);
    try {
      const payload = { ...values };
      for (const field of visibleFields) {
        const value = payload[field.name];
        if (field.type === "datetime-local" && !filters && value)
          payload[field.name] = new Date(String(value)).toISOString();
      }
      await submit(payload);
    } catch (e) {
      setError({ value: e instanceof Error ? e : "操作未完成，请重试。" });
    } finally {
      submitting.current = false;
      setBusy(false);
      onBusyChange?.(false);
    }
  }

  function change(name: string, value: FieldInput) {
    setError(undefined);
    clearFieldError(name);
    const changes: Record<string, FieldInput> = { [name]: value };
    if (
      name === "client_type" &&
      value === "public" &&
      "service_introspection_enabled" in values
    )
      changes.service_introspection_enabled = false;
    if (name === "grant_types") {
      if (!String(value).includes("authorization_code"))
        Object.assign(changes, {
          login_uri: "",
          redirect_uris: "",
          post_logout_redirect_uris: "",
          require_pkce: false,
        });
      else changes.require_pkce = true;
      if (value === "client_credentials")
        Object.assign(changes, {
          scopes: "",
          client_type: "confidential",
          service_introspection_enabled: false,
          access_token_ttl: 300,
        });
      else if (machineGrant(values))
        Object.assign(changes, {
          scopes: "openid,profile",
          access_token_ttl: 7200,
        });
    }
    for (const field of fields) {
      if (field.clearOnChange?.includes(name)) {
        changes[field.name] = undefined;
        clearFieldError(field.name);
      }
    }
    setInputs((current) => ({ ...current, ...changes }));
  }

  function renderField(f: Field) {
    if (f.type === "notice")
      return (
        <Alert
          key={f.name}
          severity={f.severity ?? "info"}
          sx={{ gridColumn: "1 / -1" }}
        >
          {t(f.label)}
          {f.hint && (
            <Typography variant="body2" sx={{ mt: 0.5 }}>
              {t(f.hint)}
            </Typography>
          )}
        </Alert>
      );
    const fieldError = t(fieldErrors[f.name]);
    if (f.type === "checkbox")
      return (
        <Box key={f.name} sx={{ minWidth: 0 }}>
          <FormControlLabel
            control={
              <Checkbox
                name={f.name}
                slotProps={{
                  input: {
                    "aria-describedby":
                      f.hint || fieldError
                        ? `${formId}-${f.name}-hint`
                        : undefined,
                    "aria-invalid": fieldError ? true : undefined,
                  },
                }}
                disabled={isDisabled(f)}
                checked={Boolean(values[f.name])}
                onChange={(e) => change(f.name, e.target.checked)}
              />
            }
            label={t(f.label)}
          />
          {(f.hint || fieldError) && (
            <FormHelperText
              id={`${formId}-${f.name}-hint`}
              error={!!fieldError}
              sx={{ mx: 0 }}
            >
              {fieldError || t(f.hint)}
            </FormHelperText>
          )}
        </Box>
      );
    const inputProps = {
      name: f.name,
      label: t(f.label),
      required: isRequired(f),
      disabled: isDisabled(f),
      error: !!fieldError,
      helperText: fieldError || t(f.hint),
      sx: {
        gridColumn: f.span === "full" || f.multiline ? "1 / -1" : undefined,
      },
      onBlur: () => {
        const message = validateField(f);
        if (message) {
          setFieldErrors((current) => ({ ...current, [f.name]: message }));
        } else {
          clearFieldError(f.name);
        }
      },
    };
    if (f.type === "tel") {
      const input = inputs[f.name];
      return (
        <PhoneNumberField
          key={f.name}
          {...inputProps}
          autoComplete={f.autoComplete}
          draft={
            isPhoneDraft(input)
              ? input
              : createPhoneDraft(String(input ?? ""), f.phoneMode)
          }
          onChange={(draft) => change(f.name, draft)}
        />
      );
    }
    const options = optionsOf(f, values);
    const input = (
      <TextField
        className="form-field"
        key={f.name}
        {...inputProps}
        size={filters ? "small" : undefined}
        value={values[f.name] ?? ""}
        fullWidth
        select={options.length > 0}
        type={
          f.type === "password" && visible[f.name] ? "text" : f.type || "text"
        }
        multiline={f.multiline}
        minRows={f.multiline ? 3 : undefined}
        placeholder={f.placeholder ? t(f.placeholder) : undefined}
        autoComplete={
          f.autoComplete ??
          (f.type === "password"
            ? f.name === "old_password"
              ? "current-password"
              : "new-password"
            : f.name === "identifier"
              ? "username"
              : undefined)
        }
        onChange={(e) => change(f.name, e.target.value)}
        slotProps={{
          ...(f.type === "datetime-local"
            ? { inputLabel: { shrink: true } }
            : {}),
          ...(f.type === "password"
            ? {
                input: {
                  endAdornment: (
                    <InputAdornment position="end">
                      <IconButton
                        disabled={busy}
                        aria-label={
                          visible[f.name] ? t("隐藏密码") : t("显示密码")
                        }
                        onClick={() =>
                          setVisible({
                            ...visible,
                            [f.name]: !visible[f.name],
                          })
                        }
                        edge="end"
                      >
                        {visible[f.name] ? <VisibilityOff /> : <Visibility />}
                      </IconButton>
                    </InputAdornment>
                  ),
                },
              }
            : {}),
          ...(f.min !== undefined || f.max !== undefined || f.step !== undefined
            ? {
                htmlInput: {
                  min: f.min,
                  max: f.max,
                  step: f.step,
                },
              }
            : {}),
        }}
      >
        {options.map(([value, title, disabled]) => (
          <MenuItem key={value} value={value} disabled={disabled === true}>
            {t(title)}
          </MenuItem>
        ))}
      </TextField>
    );
    return f.labelAction ? (
      <Box key={f.name} className="field-with-action" sx={inputProps.sx}>
        {input}
        <span>{f.labelAction}</span>
      </Box>
    ) : (
      input
    );
  }

  function renderGrid(list: Field[]) {
    return (
      <Box
        sx={{
          display: "grid",
          gridTemplateColumns: {
            xs: "minmax(0, 1fr)",
            sm:
              list.length > 3 ? "repeat(2, minmax(0, 1fr))" : "minmax(0, 1fr)",
          },
          gap: 2.5,
        }}
      >
        {list.map(renderField)}
      </Box>
    );
  }

  function renderGrouped(list: Field[]) {
    const groups: { name: string; fields: Field[] }[] = [];
    for (const field of list) {
      const name = field.group ?? "";
      let group = groups.find((item) => item.name === name);
      if (!group) {
        group = { name, fields: [] };
        groups.push(group);
      }
      group.fields.push(field);
    }
    return (
      <Stack spacing={2.5}>
        {groups.map((group, index) => (
          <Box key={group.name || index}>
            {group.name && (
              <Typography
                variant="overline"
                color="text.disabled"
                sx={{ display: "block", mb: 1, lineHeight: 1.8 }}
              >
                {t(group.name)}
              </Typography>
            )}
            {renderGrid(group.fields)}
          </Box>
        ))}
      </Stack>
    );
  }

  const formActions = (
    <Stack
      className={filters ? "filter-actions" : undefined}
      direction={fullWidthSubmit ? "column-reverse" : "row"}
      sx={{ justifyContent: "flex-end", gap: 1, pt: filters ? 0 : 0.5 }}
    >
      {onCancel && (
        <Button disabled={busy} size={submitSize} onClick={onCancel}>
          {t("取消")}
        </Button>
      )}
      <Button
        type="submit"
        fullWidth={fullWidthSubmit}
        variant="contained"
        color={submitColor}
        disabled={busy}
        size={submitSize}
        startIcon={filters && <SearchRounded />}
        sx={
          !filters && !fullWidthSubmit ? { minWidth: { sm: 128 } } : undefined
        }
      >
        {submittingState ? t("正在提交…") : t(label)}
      </Button>
    </Stack>
  );
  return (
    <Box
      component="form"
      className={filters ? "filter-form" : undefined}
      ref={formRef}
      onSubmit={onSubmit}
      noValidate
    >
      <Stack spacing={2.5}>
        {error && (
          <Alert ref={errorRef} tabIndex={-1} severity="error" role="alert">
            {error.value instanceof Error
              ? requestErrorText(error.value)
              : t(error.value)}
          </Alert>
        )}
        {presets && (
          <Stack spacing={1} sx={{ maxWidth: 480 }}>
            <TextField
              select
              size="small"
              label={t("服务商预设")}
              value={presetId}
              disabled={busy}
              helperText={t(
                "自动填充公共配置，所有字段仍可修改。切换预设保留已填的 Client ID、密钥和账户策略。",
              )}
              onChange={(event) => {
                const id = event.target.value;
                setPresetId(id);
                setPresetParameter("");
                setError(undefined);
                setFieldErrors({});
                const preset = presets.find((preset) => preset.id === id);
                if (preset)
                  setInputs((current) => ({ ...current, ...preset.values }));
              }}
            >
              <MenuItem value="">{t("自定义配置")}</MenuItem>
              {presets.map((preset) => (
                <MenuItem key={preset.id} value={preset.id}>
                  {t(preset.label)}
                </MenuItem>
              ))}
            </TextField>
            {parameter && (
              <TextField
                size="small"
                name="presetParameter"
                label={t(parameter.label)}
                helperText={t(fieldErrors.presetParameter || parameter.hint)}
                error={!!fieldErrors.presetParameter}
                required={Boolean(values.enabled)}
                disabled={busy}
                value={presetParameter}
                slotProps={{
                  htmlInput: { pattern: parameter.pattern.source },
                }}
                onChange={(event) => {
                  const input = event.target.value.trim();
                  setPresetParameter(input);
                  setError(undefined);
                  clearFieldError("presetParameter");
                  setInputs((current) => ({
                    ...current,
                    ...parameter.values(
                      parameter.pattern.test(input) ? input : "",
                    ),
                  }));
                }}
              />
            )}
            {selectedPreset && (
              <Link
                href={selectedPreset.documentationUrl}
                target="_blank"
                rel="noopener noreferrer"
                variant="body2"
              >
                {t("查看服务商接入文档")}
              </Link>
            )}
          </Stack>
        )}
        {filters ? (
          <div className="filter-grid">
            {mainFields.map(renderField)}
            {formActions}
          </div>
        ) : (
          mainFields.length > 0 && renderGrouped(mainFields)
        )}
        {advancedFields.length > 0 && (
          <Accordion
            disableGutters
            elevation={0}
            expanded={advancedOpen}
            onChange={(_, open) => setAdvancedOpen(open)}
          >
            <AccordionSummary expandIcon={<ExpandMoreRounded />}>
              <Typography>{t("可选与高级配置")}</Typography>
            </AccordionSummary>
            <AccordionDetails>{renderGrouped(advancedFields)}</AccordionDetails>
          </Accordion>
        )}
        {footer}
        {!filters && formActions}
      </Stack>
    </Box>
  );
}

const text = (name: string, label: string, required = false): Field => ({
  name,
  label,
  required,
});
const positiveInteger = (value: Values[string]) => {
  const number = Number(value);
  return Number.isInteger(number) && number > 0 && number <= 2147483647
    ? undefined
    : "请输入有效的正整数";
};
const hasOpenid = (values: Values) =>
  String(values.scopes ?? "")
    .split(",")
    .map((scope) => scope.trim())
    .includes("openid");
const organizationMode = (values: Values) =>
  values.tenant_mode === "organization" || values.tenant_mode === "both";
export const phoneField: Field = {
  name: "phone",
  label: "手机号",
  type: "tel",
};
export const userFields: Field[] = [
  { ...text("username", "用户名", true), group: "基本信息" },
  { ...text("nickname", "昵称"), group: "基本信息" },
  { ...text("email", "邮箱"), group: "联系方式", type: "email" },
  { ...phoneField, group: "联系方式" },
  {
    ...text("avatar_url", "头像 URL"),
    group: "基本信息",
    type: "url",
    span: "full",
  },
];
const needsInvitationEmail = (values: Values) =>
  values.delivery !== "account_link";
export const invitationEmailField: Field = {
  name: "email",
  label: "邀请邮箱",
  type: "email",
  required: true,
  visibleWhen: needsInvitationEmail,
};
const invitationDeliveryField: Field = {
  name: "delivery",
  label: "交付方式",
  default: "email",
  span: "full",
  options: [
    ["email", "通过邮件发送"],
    ["manual", "手动分享链接（指定邮箱）"],
    ["account_link", "手动分享开户链接"],
  ],
};
const invitationTargetFields = ["delivery", "email"];

function needsInvitationException(values: Values, domains: string[]) {
  if (!domains.length) return false;
  if (!needsInvitationEmail(values)) return true;
  const domain = String(values.email ?? "")
    .trim()
    .match(/^[^\s@]+@(\[[a-f\d:.]+\]|[^\s@:/\\?#%]+)$/i)?.[1];
  if (!domain) return false;
  try {
    return !domains.includes(new URL(`https://${domain}`).hostname);
  } catch {
    return false;
  }
}

export function invitationExceptionFields(
  domains: string[],
  accountLink = false,
): Field[] {
  const visible = (values: Values) =>
    accountLink
      ? domains.length > 0
      : needsInvitationException(values, domains);
  return [
    {
      name: "account_link_exception_notice",
      label: "此链接不绑定邮箱，需勾选域名例外并填写理由才能签发。",
      type: "notice",
      visibleWhen: (values) =>
        visible(values) && (accountLink || !needsInvitationEmail(values)),
    },
    {
      name: "domain_exception",
      label: "允许此邀请超出域名限制",
      type: "checkbox",
      visibleWhen: visible,
      clearOnChange: invitationTargetFields,
      validate: (value) =>
        !value ? "请勾选域名例外后再创建邀请。" : undefined,
    },
    {
      name: "reason",
      label: accountLink && !domains.length ? "邀请说明" : "域名例外理由",
      visibleWhen: accountLink ? undefined : visible,
      requiredWhen: visible,
      clearOnChange: invitationTargetFields,
    },
  ];
}

export function invitationFields(domains: string[]): Field[] {
  return [
    invitationDeliveryField,
    invitationEmailField,
    ...invitationExceptionFields(domains),
    {
      name: "invitation_note",
      label: "邀请说明",
      visibleWhen: (values) => !needsInvitationException(values, domains),
    },
  ];
}

export function invitationValues(values: Values, domains: string[]): Values {
  const exception = needsInvitationException(values, domains);
  return {
    delivery: values.delivery,
    email: needsInvitationEmail(values) ? values.email : undefined,
    domain_exception: exception ? values.domain_exception : undefined,
    reason: exception ? values.reason : values.invitation_note,
  };
}
function categoryOptions(
  categories: PortalCategory[] = [],
  current?: Values[string],
): FieldOptions {
  const options: FieldOptions = [["", "未分类"]];
  for (const { id, name } of categories) options.push([id, () => name]);
  if (current && !categories.some((c) => c.id === current))
    options.push([String(current), "原分类已停用（保留关联）", true]);
  return options;
}
export const appFields = (
  categories: PortalCategory[],
  current: Values[string],
  labelAction: React.ReactNode,
): Field[] => [
  {
    ...text("code", "应用标识", true),
    hint: "用于生成回调地址和区分应用，创建后不可修改。",
  },
  text("name", "应用名称", true),
  {
    name: "category_id",
    label: "应用分类",
    labelAction,
    span: "full",
    options: categoryOptions(categories, current),
  },
  { ...text("homepage_url", "应用主页"), span: "full" },
  { ...text("logo_url", "Logo URL"), span: "full" },
  { ...text("description", "应用说明"), multiline: true },
  {
    name: "session_limit_mode",
    label: "设备登录限制",
    group: "登录与访问",
    required: true,
    default: "limited",
    options: [
      ["unlimited", "关闭限制"],
      ["limited", "限制设备数量"],
    ],
    hint: "关闭限制后，同一账号可在任意数量设备上登录；限制模式会按应用维度保留最新会话。",
  },
  {
    name: "max_sessions",
    label: "最大登录设备数",
    group: "登录与访问",
    type: "number",
    required: true,
    default: 1,
    min: 1,
    step: 1,
    visibleWhen: (values) => values.session_limit_mode === "limited",
    requiredWhen: (values) => values.session_limit_mode === "limited",
    validate: positiveInteger,
    hint: "达到上限后，确认登录将退出最早的设备。减少额度会保留最新设备。",
  },
  {
    name: "tenant_mode",
    label: "租户模式",
    group: "登录与访问",
    required: true,
    options: [
      ["personal", "个人空间"],
      ["organization", "组织空间"],
      ["both", "个人及组织"],
    ],
    hint: "个人空间仅允许个人身份访问；组织空间仅限组织成员；个人及组织允许两种工作空间。选择后会展开组织准入设置。",
  },
  {
    name: "organization_access",
    label: "组织准入规则",
    group: "组织设置",
    required: true,
    options: [
      ["open", "所有符合条件的组织"],
      ["restricted", "仅明确授权的组织"],
    ],
    default: "open",
    visibleWhen: organizationMode,
    requiredWhen: organizationMode,
    hint: "仅控制组织是否能进入该应用，业务角色与数据权限仍由业务系统管理。",
  },
  {
    name: "organization_auto_access",
    label: "组织成员首次登录自动开通应用资格",
    group: "组织设置",
    type: "checkbox",
    default: false,
    visibleWhen: organizationMode,
    hint: "仅对有效组织成员生效；不会赋予个人空间访问资格。管理员明确撤销的用户仍需人工恢复。",
  },
];
const oidcOnly = (values: Values) => values.kind === "oidc";
const enabledProvider = (values: Values) => Boolean(values.enabled);
export const providerFields: Field[] = [
  {
    ...text("code", "提供方标识", true),
    group: "基本信息",
    hint: "用于区分登录渠道和生成回调地址，例如 google 或 microsoft；创建后不可修改。",
  },
  {
    ...text("name", "显示名称", true),
    group: "基本信息",
    hint: "用户在登录页看到的名称，例如“公司 Microsoft 账号”。",
  },
  {
    name: "kind",
    label: "协议类型",
    group: "基本信息",
    presetAdvanced: true,
    options: [
      ["oidc", "OpenID Connect"],
      ["oauth2", "OAuth 2.0"],
      ["wechat", "微信"],
    ],
    default: "oidc",
    hint: "按服务商接入文档选择；使用预设时已自动选好，创建后不可修改。",
  },
  {
    ...text("client_id", "Client ID"),
    group: "协议配置",
    requiredWhen: enabledProvider,
    hint: "从服务商应用控制台复制应用 ID；微信对应 AppID。启用登录前必须填写。",
  },
  {
    ...text("client_secret", "Client Secret"),
    group: "协议配置",
    type: "password",
    hint: "从服务商应用控制台复制密钥，微信对应 AppSecret；是否必填以服务商要求为准，编辑时留空保留原密钥。",
  },
  {
    ...text("issuer", "Issuer"),
    group: "协议配置",
    visibleWhen: oidcOnly,
    requiredWhen: (values) => oidcOnly(values) && enabledProvider(values),
    presetAdvanced: true,
    hint: "OIDC 身份签发者的完整地址，须与服务商元数据中的 issuer 一致，启用 OIDC 时必填。",
  },
  {
    ...text("authorization_endpoint", "授权端点"),
    group: "协议配置",
    requiredWhen: enabledProvider,
    presetAdvanced: true,
    hint: "浏览器跳转到服务商登录和授权的地址；预设已填好，自定义接入请查阅服务商文档。",
  },
  {
    ...text("token_endpoint", "令牌端点"),
    group: "协议配置",
    requiredWhen: enabledProvider,
    presetAdvanced: true,
    hint: "服务器用授权码换取令牌的地址，由服务商提供。",
  },
  {
    ...text("userinfo_endpoint", "UserInfo 端点"),
    group: "协议配置",
    requiredWhen: enabledProvider,
    presetAdvanced: true,
    hint: "获取登录用户身份和资料的接口地址，启用登录前必须填写。",
  },
  {
    ...text("jwks_uri", "JWKS URI"),
    group: "协议配置",
    visibleWhen: oidcOnly,
    requiredWhen: enabledProvider,
    presetAdvanced: true,
    hint: "服务商公布 ID Token 验签公钥的地址，仅 OIDC 需要，启用 OIDC 时必填。",
  },
  {
    ...text("scopes", "权限范围"),
    group: "协议配置",
    validate: (_, values) =>
      enabledProvider(values) && oidcOnly(values) && !hasOpenid(values)
        ? "启用 OIDC 时，权限范围必须包含 openid。"
        : undefined,
    default: "openid,profile,email",
    presetAdvanced: true,
    hint: "申请读取的用户资料权限，以英文逗号分隔。OIDC 必须包含 openid，微信网站扫码登录使用 snsapi_login。",
  },
  {
    name: "allow_registration",
    label: "允许此身份源参与注册",
    group: "账户策略",
    type: "checkbox",
    hint: "允许新用户通过此渠道注册，仍受系统和应用注册策略限制；关闭后仅供已有账号登录或绑定。",
  },
  {
    name: "enabled",
    label: "启用此身份提供方",
    group: "账户策略",
    type: "checkbox",
    default: true,
    hint: "开启后会出现在登录页；暂未填齐配置时可关闭，先保存为草稿。",
  },
  {
    ...text("icon", "图标"),
    group: "高级选项",
    advanced: true,
    options: [
      ["", "默认图标"],
      ...[
        "google",
        "github",
        "gitlab",
        "microsoft",
        "wechat",
        "oidc",
        "oauth2",
      ].map((icon) => [icon, icon]),
    ],
    hint: "可选，登录按钮使用的图标；留空使用通用图标。",
  },
  {
    ...text("settings", "扩展配置 JSON"),
    group: "高级选项",
    multiline: true,
    default: "{}",
    advanced: true,
    visibleWhen: (values) => values.kind !== "wechat",
    hint: "可选，通常保留 {}。例如 GitHub 可设置 emails_endpoint 获取邮箱；预设已包含所需配置。",
  },
];
const codeGrant = (v: Values) =>
  String(v.grant_types ?? "")
    .split(",")
    .some((g) => g.trim() === "authorization_code");
const machineGrant = (v: Values) => v.grant_types === "client_credentials";
const clientFields: Field[] = [
  {
    ...text("login_uri", "Login URI"),
    visibleWhen: codeGrant,
    group: "基本信息",
    span: "full",
  },
  { ...text("identifier", "Client ID", true), group: "基本信息" },
  { ...text("name", "客户端名称"), group: "基本信息" },
  {
    name: "client_type",
    label: "客户端类型",
    disabledWhen: machineGrant,
    group: "基本信息",
    options: [
      ["confidential", "机密客户端"],
      ["public", "公开客户端"],
    ],
    default: "confidential",
    hint: "机密客户端由服务端保管密钥；公开客户端（SPA、移动应用）不使用密钥，必须配合 PKCE。",
  },
  {
    ...text("redirect_uris", "回调地址"),
    requiredWhen: codeGrant,
    visibleWhen: codeGrant,
    group: "授权配置",
    multiline: true,
    span: "full",
    hint: "每行一个完整 URI。公开客户端可将自己控制的域名倒写为私有 Scheme，例如 com.example.app:/callback。",
  },
  {
    ...text("post_logout_redirect_uris", "退出回调地址"),
    visibleWhen: codeGrant,
    group: "授权配置",
    multiline: true,
    span: "full",
    hint: "每行一个完整 URI。公开客户端可将自己控制的域名倒写为私有 Scheme，例如 com.example.app:/callback。",
  },
  {
    name: "machine_notice",
    type: "notice",
    group: "授权配置",
    label:
      "服务调用仅限机密客户端。填写以 svc. 开头的权限，令牌有效期为 60 到 900 秒。",
    visibleWhen: machineGrant,
  },
  {
    ...text("scopes", "权限范围"),
    requiredWhen: machineGrant,
    group: "授权配置",
    default: "openid,profile,email",
  },
  {
    name: "grant_types",
    label: "授权类型",
    options: [
      ["authorization_code,refresh_token", "授权码与刷新令牌"],
      ["authorization_code", "授权码"],
      [
        "urn:ietf:params:oauth:grant-type:device_code,refresh_token",
        "设备授权与刷新令牌",
      ],
      ["urn:ietf:params:oauth:grant-type:device_code", "设备授权"],
      [
        "authorization_code,urn:ietf:params:oauth:grant-type:device_code,refresh_token",
        "授权码、设备授权与刷新令牌",
      ],
      [
        "authorization_code,urn:ietf:params:oauth:grant-type:device_code",
        "授权码与设备授权",
      ],
      ["client_credentials", "服务调用"],
    ],
    group: "授权配置",
    default: "authorization_code,refresh_token",
  },
  {
    name: "service_introspection_enabled",
    label: "允许校验本应用服务令牌",
    group: "授权配置",
    type: "checkbox",
    visibleWhen: (v) => !machineGrant(v) && v.client_type === "confidential",
  },
  {
    name: "require_pkce",
    label: "要求 PKCE",
    group: "授权配置",
    type: "checkbox",
    default: true,
    visibleWhen: (values) =>
      codeGrant(values) && values.client_type !== "public",
  },
  {
    name: "access_token_ttl",
    label: "Access Token 有效期（秒）",
    group: "令牌有效期",
    type: "number",
    default: 7200,
    min: 1,
    step: 1,
    validate: positiveInteger,
  },
  {
    name: "refresh_token_ttl",
    visibleWhen: (v) => String(v.grant_types).includes("refresh_token"),
    label: "Refresh Token 有效期（秒）",
    group: "令牌有效期",
    type: "number",
    default: 2592000,
    min: 1,
    step: 1,
    validate: positiveInteger,
  },
  {
    name: "id_token_ttl",
    label: "ID Token 有效期（秒）",
    group: "令牌有效期",
    type: "number",
    default: 7200,
    min: 1,
    step: 1,
    validate: positiveInteger,
    visibleWhen: hasOpenid,
    hint: "仅在权限范围包含 openid 时签发 ID Token。",
  },
];
// Keep both creation entry points and the edit form aligned with client policy.
export function clientFieldsFor(
  superAdmin: boolean,
  system: boolean,
  client?: ClientSummary,
): Field[] {
  const service = client?.purpose === "service";
  const canCreateService = !client && superAdmin && !system;
  return clientFields
    .filter(
      (field) =>
        field.name !== "service_introspection_enabled" ||
        (superAdmin && !system && !service),
    )
    .map((field) => {
      if (field.name !== "grant_types" || !Array.isArray(field.options))
        return field;
      const options = field.options.filter(([grant]) => {
        if (grant === "client_credentials") return service || canCreateService;
        return !service && !(system && grant.includes("device_code"));
      });
      // Editing a client with no initial grant must never enable a login flow by default.
      if (client?.grant_types?.length === 0) options.push(["", "未启用授权"]);
      if (client?.grant_types?.join(",") === "refresh_token")
        options.push(["refresh_token", "仅刷新令牌"]);
      return {
        ...field,
        options,
        disabled: service,
        default: client ? "" : field.default,
      };
    });
}

export const keyFields: Field[] = [
  { ...text("kid", "Key ID", true), group: "密钥信息" },
  {
    name: "algorithm",
    label: "签名算法",
    group: "密钥信息",
    options: ["RS256"].map((x) => [x, x]),
    default: "RS256",
  },
  {
    ...text("public_key_pem", "公钥 PEM", true),
    group: "密钥材料",
    multiline: true,
    span: "full",
  },
  {
    ...text("private_key_pem", "私钥 PEM"),
    group: "密钥材料",
    multiline: true,
    span: "full",
  },
  {
    ...text("certificate_pem", "证书 PEM"),
    group: "密钥材料",
    multiline: true,
    span: "full",
  },
  {
    name: "not_before",
    label: "生效时间",
    group: "有效期与状态",
    hint: "RFC 3339，例如 2026-10-22T00:00:00Z",
  },
  {
    name: "expires_at",
    label: "过期时间",
    group: "有效期与状态",
    hint: "RFC 3339；可留空",
  },
  {
    name: "active",
    label: "立即激活",
    group: "有效期与状态",
    type: "checkbox",
  },
];
