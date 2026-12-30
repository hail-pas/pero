import type { ViewDataMap } from "../src/api/contracts";

export const enrollmentFields = {
  allowed_methods: ["email", "phone"],
  providers: [],
  can_act: true,
  password_policy: {
    min_length: 8,
    max_length: 128,
    require_uppercase: false,
    require_lowercase: false,
    require_digit: false,
    require_special: false,
  },
} satisfies Partial<ViewDataMap["EnrollmentView"]>;

export const securityFields = {
  passkeys: [],
  passkey_enabled: false,
  readiness: {
    password: true,
    oidc: false,
    verified_contact: false,
    password_recovery: false,
    recovery_codes_remaining: 8,
  },
} satisfies Partial<ViewDataMap["SecurityView"]>;

export const appFields = {
  tenant_mode: "personal",
  organization_access: "open",
  organization_auto_access: false,
  portal_revision: 0,
  max_sessions: 1,
};
