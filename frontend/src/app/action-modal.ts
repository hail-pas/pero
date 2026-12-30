import type { Values } from "@/api/contracts";
import type { Field } from "@/components/forms/fields-form";
import type { Message } from "@/i18n";
import type { LocalRefresh } from "@/shared/actions";

interface DialogHeading {
  title: Message;
  description?: Message;
}
export type ActionModal = DialogHeading &
  (
    | {
        kind: "confirm";
        endpoint: string;
        values?: Values;
        after?: LocalRefresh;
      }
    | {
        kind: "editor";
        endpoint: string;
        fields: Field[];
        initial?: Values;
        values?: Values;
      }
    | { kind: "secret"; secret: string; label?: string }
  );

export function secretModal(purpose: string, secret: string): ActionModal {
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
  return {
    kind: "secret",
    ...labels,
    secret,
  };
}
