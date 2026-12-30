import type { Field } from "@/components/forms/fields-form";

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
