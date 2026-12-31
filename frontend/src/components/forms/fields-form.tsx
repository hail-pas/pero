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
  use,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { RequestError, requestErrorText } from "@/api/client";
import type { Values } from "@/api/contracts";
import { t, useLocale, type Message } from "@/i18n";
import {
  phoneInputError,
  PhoneNumberField,
  type PhoneNumberDraft,
  type PhoneNumberMode,
} from "./phone-number-field";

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
  /** Update related fields in the same edit, using the previous form values. */
  relatedChanges?: (value: Values[string], previous: Values) => Values;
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
    requiredWhen: (values: Values) => boolean;
    pattern: RegExp;
    invalid: string;
    values: (input: string) => Values;
  };
}

function optionsOf(field: Field, values: Values) {
  if (!field.options) return [];
  return typeof field.options === "function"
    ? field.options(values)
    : field.options;
}

type FieldInput = Values[string] | PhoneNumberDraft;

const loadPhoneParser = () => import("./phone-number");
type PhoneParser = typeof import("./phone-number");
// React's use() needs a stable promise. Event handlers can retry a failed import.
let nationalParser: Promise<PhoneParser> | undefined;

function isPhoneDraft(input: FieldInput): input is PhoneNumberDraft {
  return input !== null && typeof input === "object";
}

function formValues(
  inputs: Record<string, FieldInput>,
  phone?: PhoneParser,
): Values {
  return Object.fromEntries(
    Object.entries(inputs).map(([name, input]) => [
      name,
      isPhoneDraft(input) ? phone?.phoneSubmissionValue(input) : input,
    ]),
  );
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
  // Only the dial-code picker needs to parse a saved number before rendering.
  const hasPhone = fields.some((field) => field.type === "tel");
  const national = fields.some(
    (field) => field.type === "tel" && field.phoneMode !== "international",
  );
  const [parser, setParser] = useState<PhoneParser>();
  const phone = national
    ? use((nationalParser ??= loadPhoneParser()))
    : hasPhone
      ? parser
      : undefined;
  const waitingForPhone = hasPhone && !phone;
  useEffect(() => {
    if (!waitingForPhone) return;
    // A failed preload must not interrupt typing. Retry on submit.
    void loadPhoneParser().then(setParser, () => {});
  }, [waitingForPhone]);
  function phoneDraft(value: string, mode: PhoneNumberMode = "national") {
    return phone?.createPhoneDraft(value, mode) ?? { mode, text: value };
  }
  const formId = useId();
  const formRef = useRef<HTMLFormElement>(null);
  // A focus refresh can replace the login's CSRF token while validation loads.
  const submitRef = useRef(submit);
  useLayoutEffect(() => {
    submitRef.current = submit;
  }, [submit]);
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
            f.type === "tel" ? phoneDraft(String(value), f.phoneMode) : value,
          ];
        }),
    ),
  );
  const values = useMemo(() => formValues(inputs, phone), [inputs, phone]);
  const [presetId, setPresetId] = useState("");
  const [presetParameter, setPresetParameter] = useState("");
  const selectedPreset = presets?.find((preset) => preset.id === presetId);
  const parameter = selectedPreset?.parameter;
  const parameterRequired = parameter?.requiredWhen(values) ?? false;
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [deferredBlur, setDeferredBlur] = useState<PhoneNumberDraft>();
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
    setDeferredBlur(undefined);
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

  const isRequired = (field: Field, current = values) =>
    field.requiredWhen ? field.requiredWhen(current) : Boolean(field.required);
  const isDisabled = (field: Field) =>
    busy || field.disabled || Boolean(field.disabledWhen?.(values));
  function validateField(field: Field, values: Values) {
    if (field.type === "notice") return "";
    // A partially entered date also reads as "", which would grant permanent access.
    if (field.type === "datetime-local") {
      const control = formRef.current?.elements.namedItem(field.name);
      if (control instanceof HTMLInputElement && control.validity.badInput)
        return "请填写完整有效的日期和时间。";
    }
    const value = values[field.name];
    const input = inputs[field.name];
    if (isPhoneDraft(input)) {
      if (value === null) return phoneInputError(input);
      // A nonempty draft is waiting for normalization. Check other fields now.
      if (value === undefined && input.text.trim()) return "";
    }
    if (
      isRequired(field, values) &&
      field.type !== "checkbox" &&
      isEmpty(value)
    )
      return "此字段为必填项";
    return field.validate?.(value, values) ?? "";
  }

  function clearFieldErrors(...names: string[]) {
    setFieldErrors((current) => {
      if (!names.some((name) => current[name])) return current;
      const next = { ...current };
      for (const name of names) delete next[name];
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

  function validateForm(values: Values) {
    const nextErrors: Record<string, Message> = {};
    if (
      parameter &&
      parameterRequired &&
      !parameter.pattern.test(presetParameter)
    )
      nextErrors.presetParameter = parameter.invalid;
    for (const field of visibleFields) {
      const message = validateField(field, values);
      if (message) nextErrors[field.name] = message;
    }
    setFieldErrors(nextErrors);
    const firstInvalid = Object.keys(nextErrors)[0];
    if (firstInvalid) {
      if (advancedFields.some((field) => field.name === firstInvalid))
        setAdvancedOpen(true);
      setError({ value: nextErrors[firstInvalid] });
      focusField(firstInvalid);
      return false;
    }
    return true;
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (submitting.current || disabled) return;
    if (!validateForm(values)) return;
    submitting.current = true;
    setBusy(true);
    onBusyChange?.(true);
    setError(undefined);
    try {
      let payload = { ...values };
      if (waitingForPhone) {
        const loaded = await loadPhoneParser();
        setParser(loaded);
        // The router keeps the outgoing form mounted until its next GET finishes.
        if (!formRef.current || formRef.current.closest("[inert]")) return;
        payload = formValues(inputs, loaded);
        if (!validateForm(payload)) return;
      }
      for (const field of visibleFields) {
        const value = payload[field.name];
        if (field.type === "datetime-local" && value)
          payload[field.name] = new Date(String(value)).toISOString();
      }
      await submitRef.current(payload);
    } catch (e) {
      setError({ value: e instanceof Error ? e : "操作未完成，请重试。" });
    } finally {
      submitting.current = false;
      setBusy(false);
      onBusyChange?.(false);
    }
  }

  function change(field: Field, value: FieldInput) {
    setError(undefined);
    const changes: Record<string, FieldInput> = {
      ...(!isPhoneDraft(value) && field.relatedChanges?.(value, values)),
      [field.name]: value,
    };
    for (const other of fields)
      if (other.clearOnChange?.includes(field.name))
        changes[other.name] = undefined;
    clearFieldErrors(...Object.keys(changes));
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
    const fieldError = t(
      fieldErrors[f.name] ??
        (phone && deferredBlur && inputs[f.name] === deferredBlur
          ? validateField(f, values)
          : undefined),
    );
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
                onChange={(e) => change(f, e.target.checked)}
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
        const input = inputs[f.name];
        if (waitingForPhone && isPhoneDraft(input)) setDeferredBlur(input);
        const message = validateField(f, values);
        if (message) {
          setFieldErrors((current) => ({ ...current, [f.name]: message }));
        } else {
          clearFieldErrors(f.name);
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
              : phoneDraft(String(input ?? ""), f.phoneMode)
          }
          onChange={(draft) => change(f, draft)}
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
          f.autoComplete ?? (f.type === "password" ? "new-password" : undefined)
        }
        onChange={(e) => change(f, e.target.value)}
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
                required={parameterRequired}
                disabled={busy}
                value={presetParameter}
                slotProps={{
                  htmlInput: { pattern: parameter.pattern.source },
                }}
                onChange={(event) => {
                  const input = event.target.value.trim();
                  setPresetParameter(input);
                  setError(undefined);
                  clearFieldErrors("presetParameter");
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
