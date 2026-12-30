import type { Values, ViewDataMap } from "@/api/contracts";
import { FieldsForm } from "@/components/forms/fields-form";
import { Heading, Panel } from "@/components/page";
import { t } from "@/i18n";
import type { Actions } from "@/shared/actions";
import { InvitationForm } from "./invitations";
import { Progress } from "./progress";

export function EnrollmentAdmin({
  data,
  mutate,
  ask,
  editor,
}: { data: ViewDataMap["EnrollmentAdminView"] } & Actions) {
  const p = data.policy;
  const inherited = (values: Values) => Boolean(values.inherit);
  const notInherited = (values: Values) => !values.inherit;
  const selfService = (values: Values) =>
    !values.inherit && values.mode === "self_service";
  return (
    <>
      <Heading
        title={
          p.app_id
            ? t("应用注册与邀请（{{name}}）", { name: data.app_name })
            : t("平台注册与邀请")
        }
        back={p.app_id ? `/dashboard/apps/${p.app_id}` : undefined}
        backLabel={t("返回应用详情")}
        description={
          p.app_id
            ? t("此应用可继承平台策略或独立配置。")
            : t(
                "默认策略适用于平台和继承该策略的应用。紧急停止对所有应用生效。",
              )
        }
      />
      <Panel title={t("注册策略")}>
        <FieldsForm
          key={`${p.app_id}-${p.version}-${data.inherited}`}
          fields={[
            ...(p.app_id
              ? [
                  {
                    name: "inherit",
                    label: t("继承平台默认策略"),
                    type: "checkbox",
                    group: "策略来源",
                    hint: t(
                      "继承后使用平台默认的注册模式、域名限制与审批要求。",
                    ),
                  },
                  {
                    name: "inherit_notice",
                    label: t(
                      "当前应用继承平台默认策略。取消勾选后可单独配置。",
                    ),
                    type: "notice",
                    group: "策略来源",
                    visibleWhen: inherited,
                  },
                ]
              : []),
            {
              name: "mode",
              label: t("注册模式"),
              group: "准入规则",
              required: true,
              visibleWhen: notInherited,
              options: [
                ["closed", t("关闭")],
                ["invite_only", t("仅邀请")],
                ["self_service", t("自助注册")],
              ],
              hint: t(
                "自助注册允许访客申请开户，已有账号可申请应用访问；仅邀请或关闭时，已有账号由管理员授予访问。",
              ),
            },
            {
              name: "domains",
              label: t("允许的邮箱域名"),
              group: "准入规则",
              visibleWhen: (values) =>
                !values.inherit && values.mode !== "closed",
              hint: t(
                "逗号分隔，精确匹配域名。自助访问要求账号使用符合条件的已验证邮箱。签发不符合条件的邀请时须填写域名例外理由。",
              ),
            },
            {
              name: "approval_required",
              label: p.app_id ? t("自助访问需要审批") : t("自助开户需要审批"),
              group: "准入规则",
              type: "checkbox",
              visibleWhen: selfService,
              hint: p.app_id
                ? undefined
                : t("也适用于继承平台策略的应用访问申请。"),
            },
            ...(p.app_id && data.supports_personal_enrollment
              ? [
                  {
                    name: "first_login_auto_access",
                    label: t("首次登录自动开通"),
                    group: "准入规则",
                    type: "checkbox",
                    visibleWhen: (values: Values) =>
                      selfService(values) && !values.approval_required,
                    hint: t(
                      "首次在个人空间同意授权时开通，曾经退出、被禁止或资格到期的账号仍按原流程处理。",
                    ),
                  },
                ]
              : []),
            ...(!p.app_id
              ? [
                  {
                    name: "emergency_stop",
                    label: t("紧急停止所有注册及邀请接受"),
                    type: "checkbox",
                    group: "安全开关",
                    hint: t("开启后暂停注册、接受邀请及所有应用的自助访问。"),
                  },
                ]
              : []),
          ]}
          initial={{
            ...p,
            domains: p.domains.join(","),
            inherit: data.inherited,
          }}
          submit={(v) =>
            mutate("/dashboard/registration", {
              ...v,
              first_login_auto_access:
                !!p.app_id &&
                selfService(v) &&
                !v.approval_required &&
                !!v.first_login_auto_access,
              app: p.app_id,
              version: p.version,
            })
          }
        />
      </Panel>
      {data.can_invite && (
        <Panel
          title={t("创建邀请")}
          description={
            p.app_id
              ? t("受邀人开户后将获得「{{name}}」的访问资格。", {
                  name: data.app_name,
                })
              : t("此邀请仅用于创建平台账户。")
          }
        >
          <InvitationForm
            domains={p.domains}
            target={{ app: p.app_id }}
            mutate={mutate}
          />
        </Panel>
      )}
      <Progress data={data} actions={{ mutate, ask, editor }} />
    </>
  );
}
