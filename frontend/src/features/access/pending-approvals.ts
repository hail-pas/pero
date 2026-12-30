import { useEffect, useRef, useState } from "react";
import type { Approvals } from "@/api/contracts";
import { watchSummary } from "@/api/summary";

export function appRequestsLink(appId: string) {
  return `/dashboard/apps/${appId}/members#pending-approvals`;
}

// An unchanged poll should not render the entire workspace again.
function sameQueue(current: Approvals | null | undefined, next: Approvals) {
  if (!current?.approvals || !current.approval_apps) return false;
  const { apps, tenants, registrations } = current.approvals;
  const ids = Object.keys(apps);
  return (
    tenants === next.approvals.tenants &&
    registrations === next.approvals.registrations &&
    ids.length === Object.keys(next.approvals.apps).length &&
    ids.every((id) => apps[id] === next.approvals.apps[id]) &&
    current.approval_apps.length === next.approval_apps.length &&
    current.approval_apps.every(
      ({ id, name }, index) =>
        id === next.approval_apps[index].id &&
        name === next.approval_apps[index].name,
    )
  );
}

function validCount(value: number) {
  return Number.isSafeInteger(value) && value >= 0;
}

function validQueue(data: Partial<Approvals>): data is Approvals {
  const { approvals, approval_apps } = data;
  return (
    !!approvals &&
    validCount(approvals.registrations) &&
    validCount(approvals.tenants) &&
    !!approvals.apps &&
    typeof approvals.apps === "object" &&
    !Array.isArray(approvals.apps) &&
    Object.values(approvals.apps).every(validCount) &&
    Array.isArray(approval_apps) &&
    approval_apps.every(
      (app) => typeof app?.id === "string" && typeof app.name === "string",
    )
  );
}

export function usePendingApprovals(
  scope: string | undefined,
  session: string,
  revision: number,
  initial: Approvals | undefined,
  modalOpen: boolean,
) {
  const [summary, setSummary] = useState<{
    scope: string;
    session: string;
    initial: Approvals | undefined;
    data: Approvals | null;
  }>();

  // Keep a single poll across routes and filters within the same session.
  // Overview and queue loaders already supply a fresh summary on resume.
  const modal = useRef(modalOpen);
  useEffect(() => {
    modal.current = modalOpen;
  }, [modalOpen]);
  useEffect(() => setSummary(undefined), [scope, session, initial]);
  useEffect(() => {
    if (!scope) return;
    const update = (data: Approvals | null) =>
      setSummary((previous) => {
        if (data && sameQueue(previous ? previous.data : initial, data))
          return previous;
        return { scope, session, initial, data };
      });
    return watchSummary(
      "/dashboard/pending-approvals",
      (data, expired) => {
        if (data.approval_scope !== scope) return expired();
        if (validQueue(data))
          update({
            approvals: data.approvals,
            approval_apps: data.approval_apps,
          });
      },
      () => update(null),
      { initial: !!initial, refreshOnResume: () => !initial || modal.current },
    );
  }, [scope, session, revision, initial]);

  return summary &&
    summary.scope === scope &&
    summary.session === session &&
    summary.initial === initial
    ? summary.data
    : initial;
}
