-- ============================================================
-- User Center — Initial Schema
-- ============================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public;

-- encrypt_key 由 DatabaseConfig 管理，通过 PostgreSQL session-level custom setting 注入：
--   SET app.encrypt_key = '<key>';
-- 加密/解密函数：
--   pgp_sym_encrypt(plaintext, current_setting('app.encrypt_key'))
--   pgp_sym_decrypt(ciphertext, current_setting('app.encrypt_key'))

-- ============================================================
-- 0. Enum Types
-- ============================================================

CREATE TYPE user_status AS ENUM ('active', 'disabled', 'locked');

CREATE TYPE common_status AS ENUM ('active', 'disabled');

CREATE TYPE oauth_client_type AS ENUM ('confidential', 'public');

CREATE TYPE identity_provider_kind AS ENUM ('wechat', 'local', 'oauth2', 'oidc');

CREATE TYPE key_use AS ENUM ('sig', 'enc');

CREATE TYPE key_algorithm AS ENUM ('RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512');

CREATE TYPE identity_kind AS ENUM ('password', 'oauth');

CREATE TYPE contact_change_type AS ENUM ('email', 'phone');

CREATE TYPE contact_change_status AS ENUM ('pending', 'verified', 'cancelled', 'expired');

CREATE TYPE login_event_type AS ENUM ('login_success', 'login_failure', 'logout');

-- ============================================================
-- 1. users
-- ============================================================

CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    username citext NOT NULL,
    email citext NULL,
    email_verified_at timestamptz NULL,

    phone citext NULL,
    phone_verified_at timestamptz NULL,

    nickname text NULL,
    avatar_url text NULL,

    status user_status NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz NULL,

    CONSTRAINT ck_users_deleted_status
        CHECK (deleted_at IS NULL OR status IN ('disabled', 'locked')),

    CONSTRAINT ck_users_email_verified_requires_email
        CHECK (email IS NOT NULL OR email_verified_at IS NULL),

    CONSTRAINT ck_users_phone_verified_requires_phone
        CHECK (phone IS NOT NULL OR phone_verified_at IS NULL)
);

CREATE UNIQUE INDEX ux_users_email_alive
ON users (email)
WHERE email IS NOT NULL AND deleted_at IS NULL;

CREATE UNIQUE INDEX ux_users_phone_alive
ON users (phone)
WHERE phone IS NOT NULL AND deleted_at IS NULL;

CREATE UNIQUE INDEX ux_users_username_alive
ON users (username)
WHERE deleted_at IS NULL;

CREATE INDEX ix_users_active_username_prefix
ON users (lower(username::text) COLLATE "C") WHERE deleted_at IS NULL AND status='active';

CREATE INDEX ix_users_alive_created
ON users (created_at DESC, id DESC) WHERE deleted_at IS NULL;

CREATE INDEX ix_users_alive_status_created
ON users (status, created_at DESC, id DESC) WHERE deleted_at IS NULL;

COMMENT ON TABLE users IS
'平台账号主表。联系方式由对应的 *_verified_at 标识验证时间；逻辑删除由 deleted_at 控制。';

COMMENT ON COLUMN users.id IS
'用户主键，使用 PostgreSQL 18 内置 uuidv7() 生成。';

COMMENT ON COLUMN users.username IS
'用户名。使用 citext，大小写不敏感。';

COMMENT ON COLUMN users.email IS
'用户邮箱。使用 citext，大小写不敏感。允许为空，因为用户可能只通过第三方 OAuth 创建。';

COMMENT ON COLUMN users.email_verified_at IS
'邮箱验证时间。为空表示未验证；不为空时 email 必须存在。';

COMMENT ON COLUMN users.phone IS
'用户手机号。建议应用层统一规范化为 E.164 格式。使用 citext 主要是为了统一关键字段比较行为。';

COMMENT ON COLUMN users.phone_verified_at IS
'手机号验证时间。为空表示未验证；不为空时 phone 必须存在。';

COMMENT ON COLUMN users.nickname IS
'用户展示名称，不作为登录唯一标识。';

COMMENT ON COLUMN users.avatar_url IS
'用户头像地址，可来自本地资料或第三方 OAuth profile。';

COMMENT ON COLUMN users.status IS
'用户状态。active=正常；disabled=禁用；locked=锁定。逻辑删除由 deleted_at 字段控制，不在此枚举中。';

COMMENT ON COLUMN users.created_at IS
'创建时间。';

COMMENT ON COLUMN users.updated_at IS
'更新时间。无自定义触发器，应用层更新记录时需要同步维护。';

COMMENT ON COLUMN users.deleted_at IS
'逻辑删除时间。deleted_at 不为空时，email 和 phone 的唯一索引不再约束该历史记录。此时 status 必须为 disabled 或 locked。';

COMMENT ON INDEX ux_users_email_alive IS
'未删除用户的 email 唯一。';

COMMENT ON INDEX ux_users_phone_alive IS
'未删除用户的 phone 唯一。';

-- ============================================================
-- Tenants and organization membership
-- ============================================================
CREATE TABLE tenants (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    kind text NOT NULL CHECK (kind IN ('personal','organization')),
    name text NOT NULL,
    slug citext,
    owner_user_id uuid REFERENCES users(id) ON DELETE CASCADE,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','deleted')),
    auth_version bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ck_tenant_owner_shape CHECK (
        (kind='personal' AND owner_user_id IS NOT NULL AND slug IS NULL)
        OR (kind='organization' AND owner_user_id IS NULL)
    ),
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    max_members integer NOT NULL DEFAULT 100
        CONSTRAINT tenants_max_members_check CHECK (max_members BETWEEN 1 AND 100000),
    platform_suspended boolean NOT NULL DEFAULT false,
    inbox_visible_xid xid8 NOT NULL DEFAULT pg_current_xact_id()
);
CREATE UNIQUE INDEX ux_tenant_personal_owner ON tenants(owner_user_id) WHERE kind='personal';
CREATE UNIQUE INDEX ux_tenant_organization_slug ON tenants(slug) WHERE kind='organization' AND slug IS NOT NULL;
CREATE TABLE tenant_members (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role text NOT NULL CHECK (role IN ('owner','admin','member')),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','removed')),
    auth_version bigint NOT NULL DEFAULT 0,
    joined_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id,user_id),
    active_since_xid xid8 NOT NULL DEFAULT pg_current_xact_id()
);
CREATE INDEX ix_tenant_members_user_active ON tenant_members(user_id, tenant_id) WHERE status='active';
CREATE INDEX ix_tenant_members_active_roster
    ON tenant_members(tenant_id, (role='owner') DESC, joined_at, user_id)
    WHERE status='active';
CREATE INDEX ix_tenants_created_by ON tenants(created_by) WHERE kind='organization';
COMMENT ON COLUMN tenants.status IS 'deleted is an irreversible tombstone; existing references remain valid for history.';
COMMENT ON COLUMN tenants.max_members IS 'Maximum active memberships, including owners. Lowering the value never evicts existing members.';
COMMENT ON COLUMN tenants.platform_suspended IS 'True when platform super administrators suspended the organization; owners cannot reactivate it.';

-- Absence of an explicit policy means creation is disabled.
CREATE TABLE tenant_creation_policies (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    enabled boolean NOT NULL DEFAULT false,
    max_tenants integer NOT NULL DEFAULT 0 CHECK (max_tenants >= 0),
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- ============================================================
-- 2. apps
-- ============================================================

CREATE TABLE apps (
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    code citext NOT NULL,
    -- Bound the indexed name even at four bytes per Unicode code point.
    name text NOT NULL CONSTRAINT ck_app_name_length CHECK (char_length(name) BETWEEN 1 AND 512),

    description text NULL,
    homepage_url text NULL,
    logo_url text NULL,

    status common_status NOT NULL DEFAULT 'active',
    system boolean NOT NULL DEFAULT false,
    max_sessions integer NOT NULL DEFAULT 1 CHECK (max_sessions >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    tenant_mode text NOT NULL DEFAULT 'personal'
        CHECK (tenant_mode IN ('personal', 'organization', 'both')),
    organization_access text NOT NULL DEFAULT 'open'
        CONSTRAINT apps_organization_access_check CHECK (organization_access IN ('open','restricted')),
    organization_auto_access boolean NOT NULL DEFAULT false,
    service_token_version bigint NOT NULL DEFAULT 0,
    enforce_mfa boolean NOT NULL DEFAULT false,
    inbox_visible_xid xid8 NOT NULL DEFAULT pg_current_xact_id()
);

CREATE UNIQUE INDEX ux_apps_code
ON apps (code);

CREATE INDEX ix_apps_status
ON apps (status);

CREATE INDEX ix_portal_directory ON apps(name,id) WHERE NOT system AND status='active';

COMMENT ON TABLE apps IS
'子应用表。一个用户中心可以服务多个子应用，例如管理后台、数据平台、业务系统等。';

COMMENT ON COLUMN apps.id IS
'应用主键，uuid v7。';

COMMENT ON COLUMN apps.code IS
'应用编码，全局唯一，使用 citext。示例：admin、research-platform、data-center。';

COMMENT ON COLUMN apps.name IS
'应用展示名称。';

COMMENT ON COLUMN apps.description IS
'应用说明。';

COMMENT ON COLUMN apps.homepage_url IS
'应用首页地址。';

COMMENT ON COLUMN apps.logo_url IS
'应用 Logo 地址。';

COMMENT ON COLUMN apps.status IS
'应用状态。disabled 时不允许通过 SSO 登录该应用。';

COMMENT ON COLUMN apps.created_at IS
'创建时间。';

COMMENT ON COLUMN apps.updated_at IS
'更新时间，由应用层维护。';

-- ============================================================
-- 3. oauth_clients
-- ============================================================

CREATE FUNCTION pero_oauth_set(tokens text[], pattern text DEFAULT NULL)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT coalesce(array_ndims(tokens),1)=1 AND cardinality(tokens)=count(DISTINCT token)
           AND (pattern IS NULL OR bool_and(token COLLATE "C" ~ pattern))
    FROM unnest(tokens) token
$$;

CREATE TABLE oauth_clients (
    login_uri text,
    backchannel_logout_uri text,
    account_sync_enabled boolean NOT NULL DEFAULT false,
    account_sync_uri text,
    previous_secret_expires_at timestamptz,
    previous_secret_hash text,
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,

    identifier text NOT NULL,
    secret_hash text NULL,

    name text NULL,
    type oauth_client_type NOT NULL DEFAULT 'confidential',

    redirect_uris text[] NOT NULL,
    post_logout_redirect_uris text[] NOT NULL DEFAULT ARRAY[]::text[],

    scopes text[] NOT NULL DEFAULT ARRAY['openid', 'profile', 'email']::text[],
    grant_types text[] NOT NULL DEFAULT ARRAY['authorization_code', 'refresh_token']::text[],

    require_pkce boolean NOT NULL DEFAULT true,

    access_token_ttl_seconds integer NOT NULL DEFAULT 7200,
    refresh_token_ttl_seconds integer NOT NULL DEFAULT 2592000,
    id_token_ttl_seconds integer NOT NULL DEFAULT 7200,

    status common_status NOT NULL DEFAULT 'active',
    token_version bigint NOT NULL DEFAULT 0,

    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT ck_oauth_clients_access_token_ttl_positive
        CHECK (access_token_ttl_seconds > 0),

    CONSTRAINT ck_oauth_clients_refresh_token_ttl_positive
        CHECK (refresh_token_ttl_seconds > 0),

    CONSTRAINT ck_oauth_clients_id_token_ttl_positive
        CHECK (id_token_ttl_seconds > 0),

    CONSTRAINT ck_previous_client_secret
        CHECK ((previous_secret_hash IS NULL) = (previous_secret_expires_at IS NULL)),
    CONSTRAINT ck_account_sync_confidential
        CHECK ((NOT account_sync_enabled OR type = 'confidential')
           AND (account_sync_enabled OR account_sync_uri IS NULL)),
    CONSTRAINT ck_oauth_clients_confidential_secret
        CHECK (
            (type='confidential' AND secret_hash IS NOT NULL AND secret_issued_at IS NOT NULL)
            OR (type='public' AND secret_hash IS NULL AND previous_secret_hash IS NULL AND secret_issued_at IS NULL)
        ),
    purpose text NOT NULL DEFAULT 'user',
    service_introspection_enabled boolean NOT NULL DEFAULT false,
    CONSTRAINT uq_oauth_client_app UNIQUE (id,app_id),
    CONSTRAINT ck_client_service_inspection CHECK (NOT service_introspection_enabled OR
        (purpose='user' AND type='confidential')),
    CONSTRAINT ck_client_purpose CHECK (
        identifier NOT LIKE 'urn:pero:app:%' AND (
          (purpose='service' AND type='confidential' AND grant_types=ARRAY['client_credentials']
           AND cardinality(redirect_uris)=0 AND cardinality(post_logout_redirect_uris)=0
           AND login_uri IS NULL AND backchannel_logout_uri IS NULL AND NOT require_pkce
           AND NOT account_sync_enabled AND cardinality(scopes)>0
           AND pero_oauth_set(scopes,'^svc([.][a-z0-9_-]+)+$')
           AND access_token_ttl_seconds BETWEEN 60 AND 900)
          OR
          (purpose='user' AND pero_oauth_set(grant_types)
           AND grant_types && ARRAY['authorization_code','urn:ietf:params:oauth:grant-type:device_code']
           AND grant_types <@ ARRAY['authorization_code','refresh_token','urn:ietf:params:oauth:grant-type:device_code']
           AND (NOT ('urn:ietf:params:oauth:grant-type:device_code'=ANY(grant_types))
                OR (cardinality(scopes)>0 AND pero_oauth_set(scopes,'^(?!svc[.])[!\x23-\x5B\x5D-\x7E]+$')))
           AND array_position(redirect_uris,NULL) IS NULL AND NOT (''=ANY(redirect_uris))
           AND CASE WHEN 'urn:ietf:params:oauth:grant-type:device_code'=ANY(grant_types)
                          AND NOT ('authorization_code'=ANY(grant_types))
                    THEN login_uri IS NULL AND cardinality(post_logout_redirect_uris)=0
                    ELSE cardinality(redirect_uris)>0 END)
        )
    ),
    sync_revision bigint NOT NULL DEFAULT 0,
    credential_owner text NOT NULL DEFAULT '',
    credential_revision bigint NOT NULL DEFAULT 1,
    secret_ttl_days integer NOT NULL DEFAULT 0,
    secret_issued_at timestamptz,
    secret_expires_at timestamptz,
    last_secret_use timestamptz,
    last_previous_use timestamptz,
    CONSTRAINT ck_credential_policy CHECK (length(credential_owner)<=80 AND secret_ttl_days BETWEEN 0 AND 365
        AND (secret_ttl_days=0)=(secret_expires_at IS NULL)
        AND (type='confidential' OR (credential_owner='' AND secret_ttl_days=0)))
);

CREATE UNIQUE INDEX ux_oauth_clients_identifier
ON oauth_clients (identifier);

CREATE INDEX ix_oauth_clients_app_created
ON oauth_clients (app_id, created_at, id);

CREATE INDEX ix_oauth_clients_previous_secret_expiry
ON oauth_clients (previous_secret_expires_at) WHERE previous_secret_expires_at IS NOT NULL;

COMMENT ON COLUMN oauth_clients.token_version IS
'客户端安全策略版本，签发及在线验证 access token 时绑定。';

COMMENT ON TABLE oauth_clients IS
'子应用 OAuth Client 配置表。一个 app 可以有多个 client，例如 Web 端、移动端、测试环境、生产环境。';

COMMENT ON COLUMN oauth_clients.id IS
'Client 配置主键，uuid v7。';

COMMENT ON COLUMN oauth_clients.app_id IS
'所属子应用 ID。';

COMMENT ON COLUMN oauth_clients.identifier IS
'OAuth client_id，对外暴露给子应用。区分大小写，全局唯一。';

COMMENT ON COLUMN oauth_clients.secret_hash IS
'Client Secret 的 SHA-256 摘要。confidential client 必须配置；public client 可为空。密钥仅由服务端生成。';

COMMENT ON COLUMN oauth_clients.name IS
'Client 展示名称。';

COMMENT ON COLUMN oauth_clients.type IS
'Client 类型：confidential=后端保密客户端；public=前端或移动端公开客户端。';

COMMENT ON COLUMN oauth_clients.redirect_uris IS
'允许的 OAuth 回调地址白名单。必须精确匹配，不建议只做域名匹配。';

COMMENT ON COLUMN oauth_clients.post_logout_redirect_uris IS
'允许的登出后跳转地址白名单。';

COMMENT ON COLUMN oauth_clients.scopes IS
'允许申请的 scopes。第一阶段通常为 openid、profile、email。';

COMMENT ON COLUMN oauth_clients.grant_types IS
'用户客户端必须支持授权码或设备授权，可以追加 refresh_token。服务客户端仅允许 client_credentials。';

COMMENT ON COLUMN oauth_clients.require_pkce IS
'是否要求授权码流程使用 PKCE。公开客户端必须开启。';

COMMENT ON COLUMN oauth_clients.access_token_ttl_seconds IS
'Access Token 有效期，单位秒。';

COMMENT ON COLUMN oauth_clients.refresh_token_ttl_seconds IS
'Refresh Token 有效期，单位秒。';

COMMENT ON COLUMN oauth_clients.id_token_ttl_seconds IS
'ID Token 有效期，单位秒。';

COMMENT ON COLUMN oauth_clients.status IS
'Client 状态。disabled 时拒绝 authorize 和 token 请求。';

CREATE INDEX ix_client_expiry ON oauth_clients(secret_expires_at,id) WHERE secret_expires_at IS NOT NULL;
CREATE FUNCTION client_credential_lifetime() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        IF (OLD.secret_hash,OLD.previous_secret_hash,OLD.credential_owner,OLD.secret_ttl_days)
            IS DISTINCT FROM (NEW.secret_hash,NEW.previous_secret_hash,NEW.credential_owner,NEW.secret_ttl_days) THEN
            NEW.credential_revision := OLD.credential_revision+1;
        END IF;
        IF NEW.previous_secret_hash IS DISTINCT FROM OLD.previous_secret_hash THEN
            NEW.last_previous_use := NULL;
            IF NEW.previous_secret_hash IS NOT NULL THEN
                NEW.previous_secret_expires_at := least(NEW.previous_secret_expires_at, OLD.secret_expires_at);
                NEW.last_previous_use := OLD.last_secret_use;
            END IF;
        END IF;
    END IF;
    IF TG_OP='INSERT' OR OLD.secret_hash IS DISTINCT FROM NEW.secret_hash THEN
        NEW.last_secret_use := NULL;
        NEW.secret_issued_at := CASE WHEN NEW.secret_hash IS NOT NULL THEN statement_timestamp() END;
    END IF;
    IF NEW.type='public' THEN
        NEW.secret_ttl_days := 0;
        NEW.credential_owner := '';
    END IF;
    IF TG_OP='INSERT' OR OLD.secret_hash IS DISTINCT FROM NEW.secret_hash OR OLD.secret_ttl_days<>NEW.secret_ttl_days THEN
        NEW.secret_expires_at := CASE WHEN NEW.secret_ttl_days>0
            THEN statement_timestamp()+NEW.secret_ttl_days*interval '24 hours' END;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER client_credential_lifetime BEFORE INSERT OR UPDATE OF secret_hash,previous_secret_hash,credential_owner,secret_ttl_days
    ON oauth_clients FOR EACH ROW EXECUTE FUNCTION client_credential_lifetime();

CREATE TABLE tenant_invitations (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    invitee_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role text NOT NULL CHECK (role IN ('admin','member')),
    token_hash text UNIQUE,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','revoked','expired')),
    invited_by uuid REFERENCES users(id) ON DELETE SET NULL,
    expires_at timestamptz NOT NULL,
    accepted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    client_id uuid REFERENCES oauth_clients(id) ON DELETE SET NULL,
    notification_id uuid
);
CREATE UNIQUE INDEX ux_tenant_invitation_pending ON tenant_invitations(tenant_id,invitee_id) WHERE status='pending';
CREATE INDEX ix_tenant_invitation_expiry ON tenant_invitations(expires_at) WHERE status='pending';
CREATE INDEX ix_tenant_invitations_tenant_created ON tenant_invitations(tenant_id,created_at DESC);
CREATE INDEX ix_tenant_invitations_cleanup ON tenant_invitations(expires_at);
CREATE INDEX ix_tenant_invitations_recipient ON tenant_invitations(invitee_id, created_at DESC);
CREATE INDEX ix_tenant_invitations_pending_inviter ON tenant_invitations (invited_by, tenant_id)
    WHERE status = 'pending';

-- ============================================================
-- 4. identity_providers
-- ============================================================

CREATE TABLE identity_providers (
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    code citext NOT NULL,
    name text NOT NULL,
    kind identity_provider_kind NOT NULL,

    issuer text NULL,

    authorization_endpoint text NULL,
    token_endpoint text NULL,
    userinfo_endpoint text NULL,
    jwks_uri text NULL,
    end_session_endpoint text NULL,

    client_id text NULL,
    client_secret_enc text NULL,

    scopes text[] NOT NULL DEFAULT ARRAY[]::text[],
    settings jsonb NOT NULL DEFAULT '{}'::jsonb,

    enabled boolean NOT NULL DEFAULT true,

    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT ck_identity_providers_issuer_required
        CHECK (kind NOT IN ('local', 'oidc') OR issuer IS NOT NULL)
);

CREATE UNIQUE INDEX ux_identity_providers_code
ON identity_providers (code);

CREATE UNIQUE INDEX ux_identity_providers_local ON identity_providers (kind) WHERE kind = 'local';

CREATE INDEX ix_identity_providers_kind
ON identity_providers (kind);

COMMENT ON TABLE identity_providers IS
'身份提供方配置表。local 表示用户中心自身；github、google 等第三方也作为 provider 配置在本表。';

COMMENT ON COLUMN identity_providers.id IS
'Provider 主键，uuid v7。';

COMMENT ON COLUMN identity_providers.code IS
'Provider 编码，全局唯一。示例：local、github、google。使用 citext。';

COMMENT ON COLUMN identity_providers.name IS
'Provider 展示名称。';

COMMENT ON COLUMN identity_providers.kind IS
'Provider 类型：local=本地用户中心；oauth2=普通 OAuth2；oidc=OpenID Connect。';

COMMENT ON COLUMN identity_providers.issuer IS
'签发者标识。local 和 oidc provider 必填，用于 JWT iss；oauth2 provider 可选。';

COMMENT ON COLUMN identity_providers.authorization_endpoint IS
'授权端点。local 可填写用户中心自己的 /oauth2/authorize；GitHub/Google 填第三方授权地址。';

COMMENT ON COLUMN identity_providers.token_endpoint IS
'Token 端点。local 可填写用户中心自己的 /oauth2/token；GitHub/Google 填第三方 token 地址。';

COMMENT ON COLUMN identity_providers.userinfo_endpoint IS
'UserInfo 端点。OIDC provider 通常使用；GitHub 可配置其用户信息 API。';

COMMENT ON COLUMN identity_providers.jwks_uri IS
'JWKS 地址。local 可填写用户中心自己的 /oauth2/jwks；Google OIDC 可填写其 JWKS 地址。';

COMMENT ON COLUMN identity_providers.end_session_endpoint IS
'OIDC end_session_endpoint 端点。用于 RP-initiated logout 流程。Google、Keycloak 等支持此端点。';

COMMENT ON COLUMN identity_providers.client_id IS
'连接第三方 provider 时使用的 client_id。local provider 通常为空。';

COMMENT ON COLUMN identity_providers.client_secret_enc IS
'连接第三方 provider 时使用的 client_secret，使用 pgp_sym_encrypt 加密存储。密钥由 DatabaseConfig 通过 app.encrypt_key 注入。';

COMMENT ON COLUMN identity_providers.scopes IS
'请求第三方 provider 时默认申请的 scopes。';

COMMENT ON COLUMN identity_providers.settings IS
'Provider 扩展配置。local 可放 signing_alg、default_scopes、password_policy、allow_password_login 等配置。';

COMMENT ON COLUMN identity_providers.enabled IS
'是否启用该 provider。';

-- ============================================================
-- 5. identity_provider_keys
-- ============================================================

CREATE TABLE identity_provider_keys (
    activate_at timestamptz,
    last_issued_until timestamptz,
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    provider_id uuid NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,

    kid text NOT NULL,
    use key_use NOT NULL DEFAULT 'sig',
    algorithm key_algorithm NOT NULL DEFAULT 'RS256',

    public_key_pem text NOT NULL,
    private_key_pem_enc text NULL,
    certificate_pem text NULL,

    active boolean NOT NULL DEFAULT false,

    not_before timestamptz NULL,
    expires_at timestamptz NULL,
    revoked_at timestamptz NULL,

    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT ck_identity_provider_keys_time_order
        CHECK (expires_at IS NULL OR not_before IS NULL OR expires_at > not_before)
);

CREATE UNIQUE INDEX ux_identity_provider_keys_provider_kid
ON identity_provider_keys (provider_id, kid);

CREATE UNIQUE INDEX ux_identity_provider_keys_active_signing
ON identity_provider_keys (provider_id)
WHERE active = true AND use = 'sig' AND revoked_at IS NULL;

CREATE INDEX ix_identity_provider_keys_active
ON identity_provider_keys (active);

CREATE INDEX ix_identity_provider_keys_signing_material_expiry
ON identity_provider_keys (expires_at)
WHERE (private_key_pem_enc IS NOT NULL OR activate_at IS NOT NULL) AND expires_at IS NOT NULL;

COMMENT ON TABLE identity_provider_keys IS
'Provider 密钥表。第一阶段主要用于 local provider 的 JWT 签名和 JWKS 暴露。私钥使用 pgp_sym_encrypt 加密存储，密钥由 DatabaseConfig 通过 app.encrypt_key 注入。';

COMMENT ON COLUMN identity_provider_keys.id IS
'密钥主键，uuid v7。';

COMMENT ON COLUMN identity_provider_keys.provider_id IS
'所属 provider。通常指向 code=local 的 provider。';

COMMENT ON COLUMN identity_provider_keys.kid IS
'Key ID。区分大小写，写入 JWT header 供子应用选择验证公钥。';

COMMENT ON COLUMN identity_provider_keys.use IS
'密钥用途。sig=签名；enc=加密。第一阶段主要使用 sig。';

COMMENT ON COLUMN identity_provider_keys.algorithm IS
'JWT 签名算法，例如 RS256。';

COMMENT ON COLUMN identity_provider_keys.public_key_pem IS
'公钥 PEM。用于 JWKS 暴露和子应用验证 JWT。明文保存。';

COMMENT ON COLUMN identity_provider_keys.private_key_pem_enc IS
'私钥 PEM 加密密文。local provider 签发 JWT 时使用 pgp_sym_decrypt 解密。密钥由 DatabaseConfig 通过 app.encrypt_key 注入。';

COMMENT ON COLUMN identity_provider_keys.certificate_pem IS
'证书 PEM，可选。没有证书链时可以为空。';

COMMENT ON COLUMN identity_provider_keys.active IS
'是否为当前签名用活跃密钥。同一 provider 同一时间只允许一个 active signing key。';

COMMENT ON COLUMN identity_provider_keys.not_before IS
'密钥生效时间。为空表示立即可用。';

COMMENT ON COLUMN identity_provider_keys.expires_at IS
'密钥过期时间。过期后不应用于新 token 签名，但历史 token 验证可按业务策略保留。';

COMMENT ON COLUMN identity_provider_keys.revoked_at IS
'密钥吊销时间。吊销后不应再用于签名或验证。';

-- ============================================================
-- 6. identities
-- ============================================================

CREATE TABLE identities (
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_id uuid NOT NULL REFERENCES identity_providers(id) ON DELETE RESTRICT,

    kind identity_kind NOT NULL,

    subject text,

    password_hash text NULL,
    password_algorithm text NULL,
    password_updated_at timestamptz NULL,

    profile jsonb NOT NULL DEFAULT '{}'::jsonb,

    last_login_at timestamptz NULL,

    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    unbound_at timestamptz NULL,

    CONSTRAINT ck_identity_binding CHECK (
        (unbound_at IS NULL AND subject IS NOT NULL)
        OR (unbound_at IS NOT NULL AND kind='oauth' AND subject IS NULL AND profile='{}'::jsonb)
    ),
    CONSTRAINT ck_identities_password_shape
        CHECK (
            (
                kind = 'password'
                AND password_hash IS NOT NULL
                AND password_algorithm IS NOT NULL
            )
            OR
            (
                kind = 'oauth'
                AND password_hash IS NULL
                AND password_algorithm IS NULL
            )
        )
);

CREATE UNIQUE INDEX ux_identities_provider_subject_bound
ON identities (provider_id, subject)
WHERE unbound_at IS NULL;

CREATE UNIQUE INDEX ux_identities_one_password_per_provider
ON identities (user_id, provider_id)
WHERE kind = 'password' AND unbound_at IS NULL;

CREATE UNIQUE INDEX ux_identities_one_oauth_per_provider
ON identities (user_id, provider_id)
WHERE kind = 'oauth' AND unbound_at IS NULL;

CREATE INDEX ix_identities_user_id
ON identities (user_id);

CREATE INDEX ix_identities_provider_id
ON identities (provider_id);

CREATE INDEX ix_identities_unbound_at
ON identities (unbound_at) WHERE unbound_at IS NOT NULL;

COMMENT ON TABLE identities IS
'登录身份表。只支持 password 和 oauth 两类身份。不保存 username、email、phone、totp。';

COMMENT ON COLUMN identities.id IS
'身份主键，uuid v7。';

COMMENT ON COLUMN identities.user_id IS
'绑定的本地用户 ID。';

COMMENT ON COLUMN identities.provider_id IS
'身份提供方 ID。password 通常对应 local provider；oauth 对应 github、google 等 provider。';

COMMENT ON COLUMN identities.kind IS
'身份类型：password 或 oauth。第一阶段不设计 totp。';

COMMENT ON COLUMN identities.subject IS
'身份主体。password 身份建议使用 user_id 字符串；oauth 身份使用第三方平台返回的稳定唯一 ID，例如 Google sub 或 GitHub id。';

COMMENT ON COLUMN identities.password_hash IS
'密码哈希。仅 kind=password 时存在。';

COMMENT ON COLUMN identities.password_algorithm IS
'密码哈希算法标识，例如 pbkdf2-sha256。仅 kind=password 时存在。';

COMMENT ON COLUMN identities.password_updated_at IS
'密码最近更新时间。';

COMMENT ON COLUMN identities.profile IS
'OAuth profile 的快照，可保存第三方昵称、头像等非登录唯一标识信息；不作为绑定唯一依据。';

COMMENT ON COLUMN identities.last_login_at IS
'该身份最近一次登录时间。';

COMMENT ON COLUMN identities.unbound_at IS
'解绑时清除第三方主体和资料，保留内部身份 ID 供会话和登录记录引用。';

COMMENT ON INDEX ux_identities_provider_subject_bound IS
'防止同一个第三方账号同时绑定多个 user。provider_id + subject 在未解绑状态下唯一。';

COMMENT ON INDEX ux_identities_one_password_per_provider IS
'同一用户在同一 local provider 下只允许一个当前有效 password 身份。';

COMMENT ON INDEX ux_identities_one_oauth_per_provider IS
'同一用户在同一 OAuth provider 下只允许一个当前有效 OAuth 身份。';

-- ============================================================
-- 7. sso_sessions
-- ============================================================

CREATE TABLE sso_sessions (
    recovery_pending boolean NOT NULL DEFAULT false,
    reauthenticated_at timestamptz,
    oidc_reauthenticated_at timestamptz,
    mfa_verified_at timestamptz,
    mfa_required boolean NOT NULL DEFAULT false,
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    token_hash text NOT NULL,

    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    identity_id uuid NULL REFERENCES identities(id) ON DELETE SET NULL,
    provider_id uuid NULL REFERENCES identity_providers(id) ON DELETE SET NULL,

    ip inet NULL,
    user_agent text NULL,

    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz NULL,
    revoke_reason text NULL,

    CONSTRAINT ck_sso_sessions_expiry
        CHECK (expires_at > created_at),
    session_kind text NOT NULL DEFAULT 'browser'
    CONSTRAINT ck_session_kind CHECK (session_kind IN ('browser','device'))
);

CREATE UNIQUE INDEX ux_sso_sessions_token_hash
ON sso_sessions (token_hash);

CREATE INDEX ix_sso_sessions_identity_id
ON sso_sessions (identity_id) WHERE identity_id IS NOT NULL;

CREATE INDEX ix_sso_sessions_user_active
ON sso_sessions (user_id, revoked_at);

CREATE INDEX ix_sso_sessions_expires_at
ON sso_sessions (expires_at, id);

CREATE INDEX ix_sso_sessions_last_seen_at
ON sso_sessions (last_seen_at, id);

COMMENT ON TABLE sso_sessions IS
'用户中心 SSO 登录态表。浏览器 Cookie 中保存不透明 session token，数据库只保存 token_hash。';

COMMENT ON COLUMN sso_sessions.id IS
'SSO session 主键，uuid v7。';

COMMENT ON COLUMN sso_sessions.token_hash IS
'SSO session token 的哈希。Cookie 中不应直接使用数据库 ID。';

COMMENT ON COLUMN sso_sessions.user_id IS
'当前登录用户。';

COMMENT ON COLUMN sso_sessions.identity_id IS
'本次登录使用的身份。可能是 password 身份，也可能是 GitHub / Google OAuth 身份。';

COMMENT ON COLUMN sso_sessions.provider_id IS
'本次登录使用的 provider。冗余保存便于快速判断登录来源。';

COMMENT ON COLUMN sso_sessions.ip IS
'登录或最近活动 IP。';

COMMENT ON COLUMN sso_sessions.user_agent IS
'浏览器 User-Agent。';

COMMENT ON COLUMN sso_sessions.created_at IS
'会话创建时间。';

COMMENT ON COLUMN sso_sessions.last_seen_at IS
'最近活跃时间。';

COMMENT ON COLUMN sso_sessions.expires_at IS
'会话过期时间。';

COMMENT ON COLUMN sso_sessions.revoked_at IS
'会话撤销时间。用户退出、被踢下线、风险控制时写入。';

COMMENT ON COLUMN sso_sessions.revoke_reason IS
'会话撤销原因。';

COMMENT ON INDEX ix_sso_sessions_user_active IS
'查询用户所有有效会话（revoked_at IS NULL）及按撤销状态过滤。';

-- ============================================================
-- 8. authorization_requests
-- ============================================================

CREATE TABLE authorization_requests (
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,

    redirect_uri text NOT NULL,
    scopes text[] NOT NULL DEFAULT ARRAY[]::text[],

    client_state text NULL,
    nonce text NULL,

    code_challenge text NULL,

    prompt text NULL,
    max_age bigint NULL CHECK (max_age >= 0),
    login_hint citext NULL,

    authorized_user_id uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    diagnostic_session_id uuid REFERENCES sso_sessions(id) ON DELETE CASCADE,

    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    completed_at timestamptz NULL,

    CONSTRAINT ck_authorization_requests_expiry
        CHECK (expires_at > created_at),
    tenant_id uuid REFERENCES tenants(id)
);

CREATE INDEX ix_authorization_requests_client_id
ON authorization_requests (client_id);

CREATE INDEX ix_authorization_requests_app_id
ON authorization_requests (app_id);

CREATE INDEX ix_authorization_requests_expires_at
ON authorization_requests (expires_at);

CREATE INDEX ix_authorization_requests_tenant
ON authorization_requests (tenant_id) WHERE tenant_id IS NOT NULL;

CREATE INDEX ix_authorization_requests_diagnostic_session ON authorization_requests(diagnostic_session_id) WHERE diagnostic_session_id IS NOT NULL;

COMMENT ON TABLE authorization_requests IS
'SSO /oauth2/authorize 请求上下文表。用于在用户登录、第三方跳转、授权码生成之间保留原始请求信息。';

COMMENT ON COLUMN authorization_requests.id IS
'授权请求 ID，uuid v7。';

COMMENT ON COLUMN authorization_requests.client_id IS
'发起授权请求的 OAuth Client 内部 ID。';

COMMENT ON COLUMN authorization_requests.app_id IS
'目标子应用 ID。冗余保存是为了查询和校验方便。';

COMMENT ON COLUMN authorization_requests.redirect_uri IS
'本次请求使用的回调地址，必须来自 oauth_clients.redirect_uris 白名单。';

COMMENT ON COLUMN authorization_requests.scopes IS
'本次请求申请的 scopes。';

COMMENT ON COLUMN authorization_requests.client_state IS
'子应用传入的 state。用户中心只保存并原样回传，不应解析其业务含义。';

COMMENT ON COLUMN authorization_requests.nonce IS
'OIDC nonce，用于 ID Token 防重放。';

COMMENT ON COLUMN authorization_requests.code_challenge IS
'PKCE S256 code challenge。';

COMMENT ON COLUMN authorization_requests.prompt IS
'OIDC prompt 参数，可用于强制登录、选择账号等。第一阶段可选。';

COMMENT ON COLUMN authorization_requests.login_hint IS
'登录提示，例如用户邮箱。仅作为 UI 提示，不作为身份唯一依据。';

COMMENT ON COLUMN authorization_requests.authorized_user_id IS
'完成授权的用户 ID。用户认证成功后写入，用于审计追溯。';

COMMENT ON COLUMN authorization_requests.expires_at IS
'授权请求上下文过期时间，建议 5-10 分钟。';

COMMENT ON COLUMN authorization_requests.completed_at IS
'请求完成时间。生成授权码后可写入。';

-- Application and OAuth client sessions
CREATE TABLE app_sessions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    sso_session_id uuid NOT NULL REFERENCES sso_sessions(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    revoke_reason text
);
CREATE UNIQUE INDEX ux_app_sessions_active ON app_sessions(user_id,app_id,sso_session_id)
    WHERE revoked_at IS NULL;
CREATE INDEX ix_app_sessions_active_user ON app_sessions(app_id,user_id,created_at,id)
    WHERE revoked_at IS NULL;
CREATE INDEX ix_app_sessions_sso ON app_sessions(sso_session_id);
CREATE INDEX ix_app_sessions_latest ON app_sessions(user_id,app_id,sso_session_id,created_at DESC,id DESC);

CREATE TABLE client_sessions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    app_session_id uuid NOT NULL REFERENCES app_sessions(id) ON DELETE CASCADE,
    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    revoke_reason text
);
CREATE UNIQUE INDEX ux_client_sessions_active ON client_sessions(app_session_id,client_id,tenant_id)
    NULLS NOT DISTINCT WHERE revoked_at IS NULL;
CREATE INDEX ix_client_sessions_client ON client_sessions(client_id,revoked_at);
CREATE INDEX ix_client_sessions_parent ON client_sessions(app_session_id);
CREATE INDEX ix_client_sessions_tenant ON client_sessions(tenant_id,revoked_at) WHERE tenant_id IS NOT NULL;

-- ============================================================
-- 9. authorization_codes
-- ============================================================

CREATE TABLE authorization_codes (
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    code_hash text NOT NULL,
    admission_session_id uuid REFERENCES app_sessions(id) ON DELETE CASCADE,
    admission_revoked boolean NOT NULL DEFAULT false,
    takeover_allowed boolean NOT NULL DEFAULT false,
    client_session_id uuid REFERENCES client_sessions(id) ON DELETE CASCADE,

    authorization_request_id uuid NULL REFERENCES authorization_requests(id) ON DELETE SET NULL,

    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES sso_sessions(id) ON DELETE CASCADE,

    redirect_uri text NOT NULL,
    scopes text[] NOT NULL DEFAULT ARRAY[]::text[],

    nonce text NULL,

    code_challenge text NULL,

    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz NULL,

    CONSTRAINT ck_authorization_codes_expiry
        CHECK (expires_at > created_at),
    tenant_id uuid REFERENCES tenants(id),
    tenant_version bigint,
    tenant_member_version bigint,
    -- Outlives the disposable authorization request and its foreign key.
    diagnostic_request_id uuid
);

CREATE UNIQUE INDEX ux_authorization_codes_code_hash
ON authorization_codes (code_hash);

CREATE INDEX ix_authorization_codes_client_id
ON authorization_codes (client_id);

CREATE INDEX ix_authorization_codes_app_user
ON authorization_codes (app_id, user_id);

CREATE INDEX ix_authorization_codes_session_id
ON authorization_codes (session_id);

CREATE INDEX ix_authorization_codes_expires_at
ON authorization_codes (expires_at);
CREATE INDEX ix_authorization_codes_request
ON authorization_codes (authorization_request_id) WHERE authorization_request_id IS NOT NULL;
CREATE INDEX ix_authorization_codes_tenant_user
ON authorization_codes (tenant_id,user_id) WHERE tenant_id IS NOT NULL;

CREATE INDEX ix_authorization_codes_device ON authorization_codes(user_id,app_id,session_id);
CREATE INDEX ix_authorization_codes_admission_session ON authorization_codes(admission_session_id) WHERE admission_session_id IS NOT NULL;
CREATE INDEX ix_authorization_codes_client_session ON authorization_codes(client_session_id) WHERE client_session_id IS NOT NULL;

COMMENT ON TABLE authorization_codes IS
'SSO 授权码表。授权码只保存哈希，不保存明文。授权码短有效期且只能消费一次。';

COMMENT ON COLUMN authorization_codes.id IS
'授权码记录主键，uuid v7。';

COMMENT ON COLUMN authorization_codes.code_hash IS
'授权码哈希。真实 code 只返回给子应用，不落库。';

COMMENT ON COLUMN authorization_codes.authorization_request_id IS
'对应的 authorize 请求上下文。';

COMMENT ON COLUMN authorization_codes.user_id IS
'授权码对应的用户。';

COMMENT ON COLUMN authorization_codes.app_id IS
'授权码对应的目标应用。';

COMMENT ON COLUMN authorization_codes.client_id IS
'授权码对应的 OAuth Client 内部 ID。';

COMMENT ON COLUMN authorization_codes.session_id IS
'生成该授权码时使用的 SSO 会话。';

COMMENT ON COLUMN authorization_codes.redirect_uri IS
'授权码绑定的 redirect_uri。token 请求时必须完全一致。';

COMMENT ON COLUMN authorization_codes.scopes IS
'授权码批准的 scopes。';

COMMENT ON COLUMN authorization_codes.nonce IS
'OIDC nonce。签发 ID Token 时写入。';

COMMENT ON COLUMN authorization_codes.code_challenge IS
'PKCE S256 code challenge。';

COMMENT ON COLUMN authorization_codes.expires_at IS
'授权码过期时间，建议 3-5 分钟。';

COMMENT ON COLUMN authorization_codes.consumed_at IS
'授权码消费时间。非空表示已经换过 token，不能再次使用。';

-- ============================================================
-- 10. refresh_tokens
-- ============================================================

CREATE TABLE refresh_tokens (
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    token_hash text NOT NULL,

    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES sso_sessions(id) ON DELETE CASCADE,

    scopes text[] NOT NULL DEFAULT ARRAY[]::text[],

    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,

    revoked_at timestamptz NULL,
    revoke_reason text NULL,

    client_session_id uuid REFERENCES client_sessions(id) ON DELETE CASCADE,

    CONSTRAINT ck_refresh_tokens_expiry
        CHECK (expires_at > created_at),
    tenant_id uuid REFERENCES tenants(id),
    tenant_version bigint,
    tenant_member_version bigint
);

CREATE UNIQUE INDEX ux_refresh_tokens_token_hash
ON refresh_tokens (token_hash);

CREATE INDEX ix_refresh_tokens_user_active
ON refresh_tokens (user_id, revoked_at);

CREATE INDEX ix_refresh_tokens_client_id
ON refresh_tokens (client_id);

CREATE INDEX ix_refresh_tokens_app_user
ON refresh_tokens (app_id, user_id);

CREATE INDEX ix_refresh_tokens_session_id
ON refresh_tokens (session_id);

CREATE INDEX ix_refresh_tokens_expires_at
ON refresh_tokens (expires_at);
CREATE INDEX ix_refresh_tokens_tenant_user
ON refresh_tokens (tenant_id,user_id) WHERE tenant_id IS NOT NULL;

CREATE INDEX ix_refresh_tokens_client_session ON refresh_tokens(client_session_id) WHERE client_session_id IS NOT NULL;

COMMENT ON TABLE refresh_tokens IS
'Refresh Token 表。Access Token / ID Token 建议使用 JWT 不落库；Refresh Token 需要落库以支持撤销、轮换、单应用退出和全端退出。';

COMMENT ON COLUMN refresh_tokens.id IS
'Refresh Token 记录主键，uuid v7。';

COMMENT ON COLUMN refresh_tokens.token_hash IS
'Refresh Token 哈希。真实 refresh token 不落库。';

COMMENT ON COLUMN refresh_tokens.user_id IS
'Refresh Token 对应的用户。';

COMMENT ON COLUMN refresh_tokens.app_id IS
'Refresh Token 对应的目标应用。';

COMMENT ON COLUMN refresh_tokens.client_id IS
'Refresh Token 对应的 OAuth Client 内部 ID。';

COMMENT ON COLUMN refresh_tokens.session_id IS
'Refresh Token 来源 SSO 会话。';

COMMENT ON COLUMN refresh_tokens.scopes IS
'Refresh Token 可续期的 scopes。';

COMMENT ON COLUMN refresh_tokens.expires_at IS
'Refresh Token 过期时间。';

COMMENT ON COLUMN refresh_tokens.revoked_at IS
'Refresh Token 撤销时间。';

COMMENT ON COLUMN refresh_tokens.revoke_reason IS
'撤销原因，例如 logout、rotation、risk_control。';

-- ============================================================
-- 11. user_consents
-- ============================================================

CREATE TABLE user_consents (
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,

    scopes text[] NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),

    PRIMARY KEY (user_id, client_id)
);

CREATE INDEX ix_user_consents_client_id ON user_consents (client_id);

COMMENT ON TABLE user_consents IS
'用户对 OAuth Client 的 scope 授权同意记录。首次同意后后续 authorize 可跳过同意页。';

COMMENT ON COLUMN user_consents.user_id IS
'用户 ID。';

COMMENT ON COLUMN user_consents.client_id IS
'OAuth Client 内部 ID。';

COMMENT ON COLUMN user_consents.scopes IS
'用户同意授权的 scopes。每次重新同意时更新。';

COMMENT ON COLUMN user_consents.granted_at IS
'最近一次同意时间。';

-- ============================================================
-- 12. user_app_access
-- ============================================================

-- Application groups are platform-wide. Neither relationship grants tenant membership.
-- A random, stable WebAuthn user handle, independent of names and contact details.
CREATE TABLE passkey_users (
    user_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE,
    handle uuid NOT NULL UNIQUE DEFAULT gen_random_uuid()
);
CREATE TABLE user_passkeys (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES passkey_users ON DELETE CASCADE,
    credential_id bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    credential jsonb NOT NULL CHECK (jsonb_typeof(credential)='object'),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 64 AND name=btrim(name) AND name !~ '[[:cntrl:]]'),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
CREATE INDEX ix_passkeys_user ON user_passkeys(user_id);

CREATE TABLE access_groups (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    code citext NOT NULL UNIQUE CHECK (length(code) BETWEEN 1 AND 64),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 500),
    status common_status NOT NULL DEFAULT 'disabled',
    revision bigint NOT NULL DEFAULT 0,
    created_by uuid NOT NULL REFERENCES users(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE access_group_members (
    group_id uuid NOT NULL REFERENCES access_groups(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    granted_by uuid NOT NULL REFERENCES users(id),
    granted_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz CHECK (expires_at > granted_at),
    PRIMARY KEY (group_id,user_id),
    CONSTRAINT ck_group_member_finite_expiry CHECK (isfinite(expires_at))
);
CREATE INDEX ix_access_group_members_user ON access_group_members(user_id,group_id);
CREATE TABLE access_group_apps (
    group_id uuid NOT NULL REFERENCES access_groups(id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    granted_by uuid NOT NULL REFERENCES users(id),
    granted_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz CHECK (expires_at > granted_at),
    PRIMARY KEY (group_id,app_id),
    CONSTRAINT ck_group_app_finite_expiry CHECK (isfinite(expires_at))
);
CREATE INDEX ix_access_group_apps_app ON access_group_apps(app_id,group_id);

CREATE TABLE user_app_access (
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,

    status common_status NOT NULL DEFAULT 'active',
    token_version bigint NOT NULL DEFAULT 0,
    require_mfa boolean NOT NULL DEFAULT false,

    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    direct_source text DEFAULT 'admin' CHECK (direct_source IN ('admin','approval','invitation','self_service','super_admin')),
    direct_granted_at timestamptz DEFAULT now(),
    direct_expires_at timestamptz,
    organization_activated boolean NOT NULL DEFAULT false,
    explicit_until timestamptz,
    reminder_id uuid,
    access_revision bigint NOT NULL DEFAULT 0,
    admission_origin text NOT NULL DEFAULT 'explicit'
        CONSTRAINT ck_app_admission_origin CHECK (admission_origin IN ('explicit','organization','none')),
    PRIMARY KEY (user_id,app_id),
    CONSTRAINT ck_app_access_scope CHECK (
        (admission_origin <> 'none' OR status = 'disabled') AND
        (admission_origin <> 'organization' OR organization_activated) AND
        (explicit_until IS NULL OR (status='active' AND admission_origin='explicit'))
    ),
    CONSTRAINT ck_direct_access_dates CHECK (
        direct_expires_at IS NULL OR
        (direct_source IS NOT NULL AND direct_granted_at IS NOT NULL AND direct_granted_at < direct_expires_at)
    ),
    inbox_reminded_until timestamptz,
    inbox_visible_xid xid8 NOT NULL DEFAULT pg_current_xact_id()
);

-- A distinct search key prevents scans of already notified rows via ix_access_due.
CREATE INDEX ix_inbox_due ON user_app_access(NULLIF(explicit_until,inbox_reminded_until),app_id,user_id)
    WHERE NULLIF(explicit_until,inbox_reminded_until) IS NOT NULL;

CREATE INDEX ix_access_due ON user_app_access(explicit_until,app_id,user_id)
    WHERE explicit_until IS NOT NULL;

CREATE INDEX ix_user_app_access_app_created
ON user_app_access (app_id, created_at DESC, user_id DESC);

CREATE INDEX ix_user_app_access_app_user
ON user_app_access (app_id, user_id);

COMMENT ON COLUMN user_app_access.token_version IS
'用户应用授权版本，撤销时递增，重新授权不重置。';

COMMENT ON TABLE user_app_access IS
'用户与子应用访问关系表。使用 (user_id, app_id) 作为自然主键。';

COMMENT ON COLUMN user_app_access.user_id IS
'用户 ID。';

COMMENT ON COLUMN user_app_access.app_id IS
'应用 ID。';

COMMENT ON COLUMN user_app_access.status IS
'disabled + none 表示资格自然结束，disabled + explicit 表示明确禁止。实时访问使用 effective_user_app_access。';

COMMENT ON COLUMN user_app_access.created_at IS
'创建时间。';

COMMENT ON COLUMN user_app_access.updated_at IS
'更新时间，由应用层维护。';

-- One current request per user and application, independent of the access grant.
CREATE TABLE application_access_requests (
    id uuid NOT NULL UNIQUE,
    user_id uuid NOT NULL REFERENCES users(id),
    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'closed')),
    intent text NOT NULL DEFAULT 'join' CHECK (intent IN ('join','renew')),
    requested_until timestamptz,
    approved_until timestamptz,
    request_note text NOT NULL DEFAULT '' CHECK (length(request_note)<=500),
    -- Renewals lapse when the direct grant ends, even if a group still grants access.
    renewal_base timestamptz,
    decided_by uuid REFERENCES users(id),
    reason text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, app_id),
    CONSTRAINT ck_application_access_request_term CHECK (
        (intent='join' AND renewal_base IS NULL) OR
        (intent='renew' AND renewal_base IS NOT NULL AND requested_until IS NOT NULL
         AND renewal_base < requested_until)
    ),
    CONSTRAINT ck_application_access_request_decision CHECK (
        (status IN ('approved', 'rejected')) = (decided_by IS NOT NULL)
    )
);

CREATE INDEX ix_application_access_review_queue
    ON application_access_requests (app_id, created_at, id) WHERE status = 'pending';
CREATE INDEX ix_access_request_expiry ON application_access_requests (COALESCE(renewal_base,requested_until))
    WHERE status='pending' AND requested_until IS NOT NULL;
CREATE INDEX ix_application_access_requests_app ON application_access_requests (app_id);

CREATE VIEW current_app_requests AS
SELECT r.id,r.user_id,r.app_id,r.intent,r.request_note,r.requested_until,r.approved_until,
       r.created_at,CASE WHEN expired THEN expires_at ELSE r.updated_at END AS updated_at,
       r.reason,r.renewal_base,r.status AS stored_status,expires_at,
       CASE WHEN expired THEN 'closed' ELSE r.status END AS status
FROM application_access_requests r
CROSS JOIN LATERAL (SELECT COALESCE(r.renewal_base,r.requested_until) AS expires_at) term
CROSS JOIN LATERAL (SELECT r.status='pending' AND expires_at<=statement_timestamp() AS expired) expiry;

-- Keep the indexed renewal deadline in sync with edits to the same direct grant.
-- Replacement, removal and extensions that satisfy the request end the review.
CREATE FUNCTION sync_access_renewal() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    revised_until timestamptz;
BEGIN
    IF NEW.direct_granted_at=OLD.direct_granted_at AND OLD.direct_expires_at>statement_timestamp() THEN
        revised_until := NEW.direct_expires_at;
    END IF;
    UPDATE application_access_requests r
    SET status=CASE WHEN revised_until<r.requested_until THEN 'pending' ELSE 'closed' END,
        renewal_base=CASE WHEN revised_until<r.requested_until THEN revised_until ELSE r.renewal_base END,
        updated_at=LEAST(statement_timestamp(),r.renewal_base)
    WHERE r.user_id=NEW.user_id AND r.app_id=NEW.app_id AND r.status='pending' AND r.intent='renew';
    RETURN NEW;
END $$;
CREATE TRIGGER access_renewal_changed AFTER UPDATE OF direct_granted_at,direct_expires_at ON user_app_access
    FOR EACH ROW WHEN (OLD.direct_expires_at IS NOT NULL AND
        (OLD.direct_granted_at,OLD.direct_expires_at) IS DISTINCT FROM (NEW.direct_granted_at,NEW.direct_expires_at))
    EXECUTE FUNCTION sync_access_renewal();

-- ============================================================
-- 13. contact_change_requests
-- ============================================================

CREATE TABLE contact_change_requests (
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,

    change_type contact_change_type NOT NULL,
    new_value citext NOT NULL,

    status contact_change_status NOT NULL DEFAULT 'pending',

    verification_code_hash text NOT NULL,
    nonce text NOT NULL,

    requested_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    verified_at timestamptz NULL,
    cancelled_at timestamptz NULL,

    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT ck_contact_change_requests_expiry
        CHECK (expires_at > requested_at),

    CONSTRAINT ck_contact_change_requests_verified_time
        CHECK (status <> 'verified' OR verified_at IS NOT NULL),

    CONSTRAINT ck_contact_change_requests_cancelled_time
        CHECK (status <> 'cancelled' OR cancelled_at IS NOT NULL)
);

CREATE UNIQUE INDEX ux_contact_change_user_type_value
ON contact_change_requests (user_id, change_type, new_value);

CREATE UNIQUE INDEX ux_contact_change_one_pending_per_type
ON contact_change_requests (user_id, change_type)
WHERE status = 'pending';

CREATE UNIQUE INDEX ux_contact_change_nonce
ON contact_change_requests (nonce);

CREATE UNIQUE INDEX ux_contact_change_value_pending
ON contact_change_requests (change_type, new_value)
WHERE status = 'pending';

CREATE INDEX ix_contact_change_requests_expires_at
ON contact_change_requests (expires_at);

COMMENT ON TABLE contact_change_requests IS
'邮箱或手机号变更申请表。只保留最新有效申请，不设计 user_contacts。';

COMMENT ON COLUMN contact_change_requests.id IS
'变更申请主键，uuid v7。';

COMMENT ON COLUMN contact_change_requests.user_id IS
'申请变更联系方式的用户。';

COMMENT ON COLUMN contact_change_requests.change_type IS
'变更类型：email 或 phone。';

COMMENT ON COLUMN contact_change_requests.new_value IS
'申请变更的新邮箱或新手机号。比较规则与 users 的联系方式一致，由应用层负责格式校验。';

COMMENT ON COLUMN contact_change_requests.status IS
'申请状态：pending=待验证；verified=已验证；cancelled=已取消；expired=已过期。';

COMMENT ON COLUMN contact_change_requests.verification_code_hash IS
'验证码哈希。验证码明文不落库。';

COMMENT ON COLUMN contact_change_requests.requested_at IS
'申请时间。重复申请同一个值时可刷新该时间。';

COMMENT ON COLUMN contact_change_requests.expires_at IS
'验证码或申请过期时间。';

COMMENT ON COLUMN contact_change_requests.verified_at IS
'验证成功时间。status=verified 时必须存在。';

COMMENT ON COLUMN contact_change_requests.cancelled_at IS
'取消时间。status=cancelled 时必须存在。';

COMMENT ON INDEX ux_contact_change_user_type_value IS
'同一用户、同一变更类型、同一新值只保留一条记录；重复申请同一个值时应更新现有记录。';

COMMENT ON INDEX ux_contact_change_one_pending_per_type IS
'同一用户同一变更类型只允许一个 pending 申请，用于保证只保留最新待验证申请。';

COMMENT ON INDEX ux_contact_change_value_pending IS
'同一个新邮箱或新手机号在 pending 状态下全局唯一；已验证值由 users 表的 email/phone 唯一索引约束。';

-- ============================================================
-- 14. password_reset_tokens
-- ============================================================

CREATE TABLE password_reset_tokens (
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,

    token_hash text NOT NULL,

    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz NULL,

    CONSTRAINT ck_password_reset_tokens_expiry
        CHECK (expires_at > issued_at)
);

CREATE UNIQUE INDEX ux_password_reset_tokens_hash
ON password_reset_tokens (token_hash);

CREATE INDEX ix_password_reset_tokens_user_id
ON password_reset_tokens (user_id);

CREATE INDEX ix_password_reset_tokens_expires_at
ON password_reset_tokens (expires_at);

CREATE INDEX ix_password_reset_tokens_consumed_at
ON password_reset_tokens (consumed_at)
WHERE consumed_at IS NOT NULL;

COMMENT ON TABLE password_reset_tokens IS
'密码重置 token 消费表。token 明文不落库，只保存 hash；提交重置时事务内一次性标记 consumed，防重放。';

COMMENT ON COLUMN password_reset_tokens.token_hash IS
'password reset JWT 的 SHA-256 哈希。';

COMMENT ON COLUMN password_reset_tokens.consumed_at IS
'消费时间。非空表示 token 已使用，不能再次重置密码。';

-- ============================================================
-- 15. login_events
-- ============================================================

CREATE TABLE login_events (
    id uuid PRIMARY KEY DEFAULT uuidv7(),

    user_id uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    identity_id uuid NULL REFERENCES identities(id) ON DELETE SET NULL,
    provider_id uuid NULL REFERENCES identity_providers(id) ON DELETE SET NULL,

    event_type login_event_type NOT NULL,

    ip inet NULL,
    user_agent text NULL,

    detail jsonb NOT NULL DEFAULT '{}'::jsonb,

    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX ix_login_events_identity_id
ON login_events (identity_id) WHERE identity_id IS NOT NULL;

CREATE INDEX ix_login_events_created_at
ON login_events (created_at DESC, id DESC);

CREATE INDEX ix_login_events_provider_created
ON login_events (provider_id, created_at DESC, id DESC) WHERE provider_id IS NOT NULL;

CREATE INDEX ix_login_events_type
ON login_events (event_type, created_at DESC, id DESC);

CREATE INDEX ix_login_events_ip_created
ON login_events (ip, created_at DESC, id DESC) WHERE ip IS NOT NULL;

COMMENT ON TABLE login_events IS
'登录事件审计表。记录所有登录成功、失败和登出事件，用于安全监控和审计追溯。';

COMMENT ON COLUMN login_events.id IS
'事件主键，uuid v7。';

COMMENT ON COLUMN login_events.user_id IS
'关联用户 ID。登录失败时可能为空（用户不存在或输入错误）。ON DELETE SET NULL 保留历史记录。';

COMMENT ON COLUMN login_events.identity_id IS
'关联身份 ID。记录本次登录使用的具体身份。';

COMMENT ON COLUMN login_events.provider_id IS
'关联 provider ID。记录登录使用的身份提供方。';

COMMENT ON COLUMN login_events.event_type IS
'事件类型：login_success=登录成功；login_failure=登录失败；logout=登出。';

COMMENT ON COLUMN login_events.ip IS
'事件发生时的客户端 IP。';

COMMENT ON COLUMN login_events.user_agent IS
'事件发生时的浏览器 User-Agent。';

COMMENT ON COLUMN login_events.detail IS
'事件详情。可记录失败原因（wrong_password、account_locked、provider_error 等）、登录方式等扩展信息。';

COMMENT ON COLUMN login_events.created_at IS
'事件发生时间。';

-- A NULL application identifies the platform policy. Other rows override it.
CREATE SEQUENCE registration_policy_version_seq;
CREATE TABLE registration_policies (
    app_id uuid REFERENCES apps(id) ON DELETE CASCADE,
    mode text NOT NULL CHECK (mode IN ('closed','invite_only','self_service')),
    domains text[] NOT NULL DEFAULT '{}',
    approval_required boolean NOT NULL DEFAULT true,
    emergency_stop boolean NOT NULL DEFAULT false,
    version bigint NOT NULL DEFAULT nextval('registration_policy_version_seq'),
    CONSTRAINT uq_registration_policies_app UNIQUE NULLS NOT DISTINCT (app_id),
    CONSTRAINT ck_registration_policies_emergency_stop CHECK (app_id IS NULL OR NOT emergency_stop),
    first_login_auto_access boolean NOT NULL DEFAULT false,
    CONSTRAINT ck_first_login_auto_access CHECK (NOT first_login_auto_access OR
        (app_id IS NOT NULL AND mode='self_service' AND NOT approval_required))
);
ALTER SEQUENCE registration_policy_version_seq OWNED BY registration_policies.version;

CREATE TABLE enrollments (
    id uuid PRIMARY KEY,
    app_id uuid REFERENCES apps(id) ON DELETE CASCADE,
    group_id uuid REFERENCES access_groups(id) ON DELETE CASCADE,
    client_id uuid REFERENCES oauth_clients(id) ON DELETE SET NULL,
    auth_request_id uuid REFERENCES authorization_requests(id) ON DELETE SET NULL,
    email citext,
    phone citext,
    invitation boolean NOT NULL DEFAULT false,
    invited_by uuid REFERENCES users(id),
    manual_delivery boolean NOT NULL DEFAULT false,
    domain_exception boolean NOT NULL DEFAULT false,
    reason text NOT NULL DEFAULT '',
    token_hash text NOT NULL UNIQUE,
    status text NOT NULL DEFAULT 'pending_verification' CHECK (status IN ('pending_verification','pending_approval','ready','completed','rejected','revoked','expired')),
    verified_at timestamptz,
    approved_by uuid REFERENCES users(id),
    approved_at timestamptz,
    provider_id uuid REFERENCES identity_providers(id),
    subject text,
    completed_user_id uuid REFERENCES users(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    last_sent_at timestamptz NOT NULL DEFAULT now(),
    tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
    CHECK (invitation=(invited_by IS NOT NULL)),
    CONSTRAINT ck_enrollment_group CHECK (group_id IS NULL OR (invitation AND app_id IS NULL)),
    CHECK (NOT domain_exception OR invitation),
    CHECK ((provider_id IS NULL)=(subject IS NULL)),
    CONSTRAINT ck_enrollment_contact CHECK (
        CASE WHEN manual_delivery THEN invitation AND phone IS NULL
             ELSE num_nonnulls(email, phone) = 1
        END
    ),
    organization_role text,
    invited_account uuid REFERENCES users,
    CONSTRAINT ck_enrollment_organization CHECK (
        (organization_role IS NULL AND invited_account IS NULL) OR
        (organization_role IS NOT NULL AND organization_role IN ('member','admin')
         AND tenant_id IS NOT NULL AND email IS NOT NULL AND invitation
         AND NOT manual_delivery AND NOT domain_exception AND app_id IS NULL
         AND group_id IS NULL AND provider_id IS NULL AND auth_request_id IS NULL)
    )
);
CREATE INDEX ix_enrollments_expiry ON enrollments(expires_at);
CREATE INDEX ix_enrollments_pending_expiry ON enrollments(expires_at)
    WHERE status IN ('pending_verification','pending_approval','ready');
CREATE INDEX ix_enrollments_pending_inviter ON enrollments(invited_by)
    WHERE invited_by IS NOT NULL AND status IN ('pending_verification','pending_approval','ready');
CREATE INDEX ix_enrollments_pending_approver ON enrollments(approved_by)
    WHERE approved_by IS NOT NULL AND status IN ('pending_verification','pending_approval','ready');
CREATE INDEX ix_enrollments_app ON enrollments(app_id);
CREATE INDEX ix_enrollments_group ON enrollments(group_id) WHERE group_id IS NOT NULL;
CREATE INDEX ix_enrollments_completed_user ON enrollments(completed_user_id) WHERE completed_user_id IS NOT NULL;
CREATE INDEX ix_enrollments_auth_request ON enrollments(auth_request_id) WHERE auth_request_id IS NOT NULL;
-- Unaddressed manual links are distinct. Addressed invitations are unique per scope.
CREATE UNIQUE INDEX ux_enrollments_invitation ON enrollments(email, app_id, group_id, tenant_id) NULLS NOT DISTINCT
    WHERE invitation AND email IS NOT NULL AND status IN ('pending_verification','pending_approval','ready');
CREATE INDEX ix_enrollments_email_created ON enrollments(email,created_at DESC,id DESC) WHERE email IS NOT NULL;
CREATE INDEX ix_enrollments_phone_created ON enrollments(phone,created_at DESC,id DESC)
    WHERE phone IS NOT NULL;
-- Durable, encrypted notification delivery.
CREATE INDEX ix_organization_enrollments ON enrollments(tenant_id,created_at DESC,id DESC) WHERE organization_role IS NOT NULL;
CREATE INDEX ix_organization_invitee ON enrollments(invited_account) WHERE invited_account IS NOT NULL;

CREATE TABLE notification_outbox (
    id uuid PRIMARY KEY,
    payload_enc bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    user_id uuid REFERENCES users(id) ON DELETE CASCADE,
    kind text NOT NULL,
    lease_id uuid,
    leased_until timestamptz,
    enrollment_id uuid REFERENCES enrollments(id) ON DELETE CASCADE,
    CONSTRAINT ck_notification_outbox_owner CHECK (num_nonnulls(user_id, enrollment_id) = 1)
);
CREATE INDEX ix_notification_outbox_due ON notification_outbox (next_attempt_at);
CREATE INDEX ix_notification_outbox_user_kind ON notification_outbox (user_id, kind) WHERE user_id IS NOT NULL;
CREATE INDEX ix_notification_outbox_enrollment ON notification_outbox (enrollment_id) WHERE enrollment_id IS NOT NULL;
CREATE INDEX ix_notification_outbox_expiry ON notification_outbox (expires_at);

-- Keep audit metadata independent of mutable/deleted user records. Never store request bodies.
CREATE TABLE audit_events (
    details jsonb NOT NULL DEFAULT '{}',
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    actor_id uuid NOT NULL,
    actor_username text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    ip inet,
    user_agent text,
    request_id text,
    outcome text NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending', 'success', 'failure')),
    http_status integer,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_audit_events_created_at ON audit_events (created_at DESC, id DESC);
CREATE INDEX ix_audit_events_actor ON audit_events (actor_id, created_at DESC, id DESC);
CREATE INDEX ix_audit_request_id ON audit_events (request_id) WHERE request_id IS NOT NULL;
CREATE INDEX ix_login_events_user_created ON login_events (user_id, created_at DESC, id DESC);

CREATE SEQUENCE admin_permission_revision_seq;

CREATE TABLE admin_roles (
    user_id uuid PRIMARY KEY REFERENCES users(id),
    role text NOT NULL CHECK (role IN ('super_admin','admin')),
    permission_revision bigint NOT NULL DEFAULT nextval('admin_permission_revision_seq')
);

ALTER SEQUENCE admin_permission_revision_seq OWNED BY admin_roles.permission_revision;

CREATE TABLE admin_permissions (
    user_id uuid NOT NULL REFERENCES admin_roles(user_id) ON DELETE CASCADE,
    permission text NOT NULL,
    PRIMARY KEY (user_id, permission)
);
CREATE TABLE admin_app_permissions (
    user_id uuid NOT NULL REFERENCES admin_roles(user_id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    permission text NOT NULL,
    PRIMARY KEY (user_id, app_id, permission)
);
CREATE INDEX ix_admin_app_permissions_app ON admin_app_permissions(app_id, user_id);

CREATE TABLE user_mfa (
    assisted_recovery_expires_at timestamptz,
    assisted_recovery_hash text,
    user_id uuid PRIMARY KEY REFERENCES users(id),
    secret_enc bytea NOT NULL,
    pending_secret_enc bytea,
    setup_session uuid REFERENCES sso_sessions(id) ON DELETE SET NULL,
    enabled boolean NOT NULL DEFAULT false,
    setup_expires_at timestamptz NOT NULL DEFAULT now() + interval '5 minutes',
    last_step bigint NOT NULL DEFAULT -1,
    recovery_hashes text[] NOT NULL DEFAULT '{}',
    CONSTRAINT assisted_recovery_pair CHECK (
        (assisted_recovery_hash IS NULL) = (assisted_recovery_expires_at IS NULL)
    )
);


CREATE INDEX ix_user_mfa_setup_session ON user_mfa(setup_session) WHERE setup_session IS NOT NULL;
CREATE INDEX ix_user_mfa_setup_expiry ON user_mfa(setup_expires_at)
    WHERE NOT enabled OR pending_secret_enc IS NOT NULL;
CREATE INDEX ix_user_mfa_recovery_expiry ON user_mfa(assisted_recovery_expires_at)
    WHERE assisted_recovery_expires_at IS NOT NULL;

-- Operational metadata never contains codes, links, raw recipients or gateway bodies.
CREATE TABLE notification_deliveries (
    id uuid PRIMARY KEY,
    user_id uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    kind text NOT NULL,
    channel text NOT NULL,
    recipient text NOT NULL,
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','retrying','delivered','expired','cancelled')),
    attempts integer NOT NULL DEFAULT 0,
    last_error text NULL,
    http_status integer NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    enrollment_id uuid REFERENCES enrollments(id) ON DELETE SET NULL
);
CREATE INDEX ix_notification_deliveries_enrollment ON notification_deliveries (enrollment_id) WHERE enrollment_id IS NOT NULL;
CREATE INDEX ix_notification_deliveries_created ON notification_deliveries (created_at DESC, id DESC);
CREATE INDEX ix_notification_deliveries_status ON notification_deliveries (status, created_at DESC, id DESC);
CREATE INDEX ix_notification_deliveries_cleanup ON notification_deliveries (updated_at) WHERE status IN ('delivered','expired','cancelled');


-- Credential invalidation already deletes queued messages in the same transaction.
-- Capture cancellation here so every existing invalidation path remains authoritative.
CREATE FUNCTION notification_outbox_deleted() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE notification_deliveries
    SET status = CASE WHEN OLD.expires_at <= now() THEN 'expired' ELSE 'cancelled' END,
        updated_at = now()
    WHERE id = OLD.id AND status IN ('queued','retrying');
    RETURN OLD;
END;
$$;
CREATE TRIGGER notification_outbox_deleted AFTER DELETE ON notification_outbox
FOR EACH ROW EXECUTE FUNCTION notification_outbox_deleted();

CREATE FUNCTION cancel_tenant_invitation_notification() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM notification_outbox WHERE id=OLD.notification_id;
    RETURN NEW;
END;
$$;
CREATE TRIGGER tenant_invitation_notification_cancelled
    AFTER UPDATE OF status ON tenant_invitations
    FOR EACH ROW
    WHEN (OLD.status='pending' AND NEW.status<>'pending' AND OLD.notification_id IS NOT NULL)
    EXECUTE FUNCTION cancel_tenant_invitation_notification();

-- These messages belong to the account, but their queued payload has a fixed destination.
CREATE FUNCTION cancel_stale_access_notifications() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM notification_outbox o USING notification_deliveries d
    WHERE o.user_id=NEW.id AND o.id=d.id AND o.kind IN ('tenant_invitation','app_access_expiring')
      AND (NEW.status<>'active'
           OR (d.channel='email' AND (NEW.email IS DISTINCT FROM OLD.email OR NEW.email_verified_at IS NULL))
           OR (d.channel='phone' AND (NEW.phone IS DISTINCT FROM OLD.phone OR NEW.phone_verified_at IS NULL)));
    RETURN NEW;
END $$;
CREATE TRIGGER user_access_notifications_changed
    AFTER UPDATE OF email,email_verified_at,phone,phone_verified_at,status ON users
    FOR EACH ROW EXECUTE FUNCTION cancel_stale_access_notifications();

CREATE TABLE backchannel_logout_deliveries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id uuid NOT NULL,
    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    user_id uuid NOT NULL,
    endpoint text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL DEFAULT now() + interval '1 day',
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    lease_id uuid,
    leased_until timestamptz,
    delivered_at timestamptz,
    expired_at timestamptz,
    last_error text,
    UNIQUE(session_id, client_id)
);
CREATE INDEX ix_backchannel_logout_deliveries_due ON backchannel_logout_deliveries(next_attempt_at)
WHERE delivered_at IS NULL AND expired_at IS NULL;
CREATE INDEX ix_backchannel_logout_deliveries_pending_expiry ON backchannel_logout_deliveries(expires_at)
WHERE delivered_at IS NULL AND expired_at IS NULL;
CREATE INDEX ix_logout_history ON backchannel_logout_deliveries(created_at,id);
CREATE INDEX ix_logout_client_history ON backchannel_logout_deliveries(client_id,created_at,id);
CREATE INDEX ix_logout_undelivered_history ON backchannel_logout_deliveries(created_at,id)
    WHERE delivered_at IS NULL;

-- A terminal RP session transition queues exactly one logout notification.
CREATE FUNCTION enqueue_backchannel_logout() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO backchannel_logout_deliveries(session_id,client_id,user_id,endpoint)
    SELECT NEW.id,NEW.client_id,a.user_id,c.backchannel_logout_uri
    FROM app_sessions a JOIN oauth_clients c ON c.id=NEW.client_id
    WHERE a.id=NEW.app_session_id AND c.backchannel_logout_uri IS NOT NULL
    ON CONFLICT(session_id,client_id) DO NOTHING;
    UPDATE refresh_tokens SET revoked_at=NEW.revoked_at,revoke_reason=NEW.revoke_reason
    WHERE client_session_id=NEW.id AND (revoked_at IS NULL OR revoke_reason='rotation');
    DELETE FROM authorization_codes k USING app_sessions a
    WHERE a.id=NEW.app_session_id AND k.user_id=a.user_id AND k.app_id=a.app_id
        AND k.session_id=a.sso_session_id AND k.client_id=NEW.client_id
        AND k.tenant_id IS NOT DISTINCT FROM NEW.tenant_id;
    RETURN NEW;
END $$;
CREATE TRIGGER client_session_backchannel_logout AFTER UPDATE OF revoked_at ON client_sessions
FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
EXECUTE FUNCTION enqueue_backchannel_logout();

CREATE FUNCTION revoke_app_session_children() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE client_sessions SET revoked_at=NEW.revoked_at,revoke_reason=NEW.revoke_reason
    WHERE app_session_id=NEW.id AND revoked_at IS NULL;
    RETURN NEW;
END $$;
CREATE TRIGGER app_session_revocation AFTER UPDATE OF revoked_at ON app_sessions
FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
EXECUTE FUNCTION revoke_app_session_children();

CREATE FUNCTION enqueue_sso_logout() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM id FROM app_sessions WHERE sso_session_id=NEW.id AND revoked_at IS NULL
    ORDER BY id FOR UPDATE;
    UPDATE app_sessions SET revoked_at=NEW.revoked_at,revoke_reason=NEW.revoke_reason
    WHERE sso_session_id=NEW.id AND revoked_at IS NULL;
    RETURN NEW;
END $$;
CREATE TRIGGER session_backchannel_logout AFTER UPDATE OF revoked_at ON sso_sessions
FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
EXECUTE FUNCTION enqueue_sso_logout();

-- The cascade removes child sessions and grants. Queue their logout before deletion.
CREATE FUNCTION enqueue_sso_delete_logout() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO backchannel_logout_deliveries(session_id,client_id,user_id,endpoint)
    SELECT r.id,r.client_id,a.user_id,c.backchannel_logout_uri
    FROM app_sessions a
    JOIN client_sessions r ON r.app_session_id=a.id
    JOIN oauth_clients c ON c.id=r.client_id
    WHERE a.sso_session_id=OLD.id AND a.revoked_at IS NULL AND r.revoked_at IS NULL
      AND c.backchannel_logout_uri IS NOT NULL
    ON CONFLICT(session_id,client_id) DO NOTHING;
    RETURN OLD;
END $$;
CREATE TRIGGER session_delete_backchannel_logout BEFORE DELETE ON sso_sessions
FOR EACH ROW WHEN (OLD.revoked_at IS NULL) EXECUTE FUNCTION enqueue_sso_delete_logout();

CREATE FUNCTION cancel_access_reminder() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM notification_outbox WHERE id=OLD.reminder_id;
    NEW.reminder_id := NULL;
    RETURN NEW;
END $$;
CREATE TRIGGER access_reminder_changed BEFORE UPDATE OF explicit_until ON user_app_access
    FOR EACH ROW WHEN (OLD.reminder_id IS NOT NULL AND OLD.explicit_until IS DISTINCT FROM NEW.explicit_until)
    EXECUTE FUNCTION cancel_access_reminder();

CREATE FUNCTION enqueue_app_logout() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM id FROM app_sessions WHERE user_id=NEW.user_id AND app_id=NEW.app_id AND revoked_at IS NULL
    ORDER BY id FOR UPDATE;
    UPDATE app_sessions SET revoked_at=clock_timestamp(),revoke_reason='app_access_changed'
    WHERE user_id=NEW.user_id AND app_id=NEW.app_id AND revoked_at IS NULL;
    RETURN NEW;
END $$;
CREATE TRIGGER app_backchannel_logout AFTER UPDATE OF token_version,status ON user_app_access
FOR EACH ROW WHEN (OLD.token_version IS DISTINCT FROM NEW.token_version OR OLD.status IS DISTINCT FROM NEW.status)
EXECUTE FUNCTION enqueue_app_logout();

-- Keep the unused scope predicates out of the plan so each revocation can use its indexes.
CREATE FUNCTION retire_client_context(p_client uuid,p_tenant uuid,p_user uuid,p_reason text)
RETURNS void LANGUAGE plpgsql SET plan_cache_mode = force_custom_plan AS $$
BEGIN
    PERFORM a.id FROM app_sessions a
    WHERE a.revoked_at IS NULL AND (p_user IS NULL OR a.user_id=p_user)
      AND EXISTS (SELECT 1 FROM client_sessions c WHERE c.app_session_id=a.id AND c.revoked_at IS NULL
        AND (p_client IS NULL OR c.client_id=p_client) AND (p_tenant IS NULL OR c.tenant_id=p_tenant))
    ORDER BY a.id FOR UPDATE;
    UPDATE client_sessions c SET revoked_at=clock_timestamp(),revoke_reason=p_reason
    FROM app_sessions a WHERE a.id=c.app_session_id AND c.revoked_at IS NULL
      AND (p_user IS NULL OR a.user_id=p_user)
      AND (p_client IS NULL OR c.client_id=p_client) AND (p_tenant IS NULL OR c.tenant_id=p_tenant);
    UPDATE app_sessions a SET revoked_at=clock_timestamp(),revoke_reason=p_reason
    WHERE a.revoked_at IS NULL AND (p_user IS NULL OR a.user_id=p_user)
      AND EXISTS (SELECT 1 FROM client_sessions c WHERE c.app_session_id=a.id
        AND (p_client IS NULL OR c.client_id=p_client) AND (p_tenant IS NULL OR c.tenant_id=p_tenant))
      AND NOT EXISTS (SELECT 1 FROM client_sessions c WHERE c.app_session_id=a.id AND c.revoked_at IS NULL);
END $$;
CREATE FUNCTION enqueue_client_logout() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM retire_client_context(NEW.id,NULL,NULL,'client_policy_changed');
    RETURN NEW;
END $$;
CREATE TRIGGER client_backchannel_logout AFTER UPDATE OF token_version ON oauth_clients
FOR EACH ROW WHEN (OLD.token_version IS DISTINCT FROM NEW.token_version)
EXECUTE FUNCTION enqueue_client_logout();

CREATE FUNCTION revoke_tenant_sessions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM retire_client_context(NULL,NEW.id,NULL,'tenant_policy_changed');
    RETURN NEW;
END $$;
CREATE TRIGGER tenant_session_revocation AFTER UPDATE OF auth_version ON tenants
FOR EACH ROW WHEN (OLD.auth_version IS DISTINCT FROM NEW.auth_version)
EXECUTE FUNCTION revoke_tenant_sessions();

CREATE FUNCTION revoke_member_sessions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM retire_client_context(NULL,NEW.tenant_id,NEW.user_id,'tenant_membership_changed');
    RETURN NEW;
END $$;
CREATE TRIGGER tenant_member_session_revocation AFTER UPDATE OF auth_version ON tenant_members
FOR EACH ROW WHEN (OLD.auth_version IS DISTINCT FROM NEW.auth_version)
EXECUTE FUNCTION revoke_member_sessions();

-- Account synchronization carries identifiers only; applications fetch current state.
-- Tenant identity is retained for downstream reconciliation, even after deletion.
CREATE TABLE account_sync_deliveries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    user_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('sync.requested','account.updated','account.status_changed','account.deleted','membership.granted','membership.revoked','tenant.membership.changed')),
    endpoint text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL DEFAULT now()+interval '1 day',
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    lease_id uuid,
    leased_until timestamptz,
    delivered_at timestamptz,
    cancelled_at timestamptz,
    expired_at timestamptz,
    last_error text,
    tenant_id uuid,
    resync_id uuid
);
COMMENT ON COLUMN account_sync_deliveries.tenant_id IS
    'Tenant identity of a membership change, including deleted tenants; intentionally not a foreign key.';
CREATE INDEX ix_account_sync_deliveries_due ON account_sync_deliveries(next_attempt_at)
WHERE delivered_at IS NULL AND cancelled_at IS NULL AND expired_at IS NULL;
CREATE INDEX ix_account_sync_deliveries_pending_expiry ON account_sync_deliveries(expires_at)
WHERE delivered_at IS NULL AND cancelled_at IS NULL AND expired_at IS NULL;
CREATE INDEX ix_sync_history ON account_sync_deliveries(created_at,id);
CREATE INDEX ix_sync_client_history ON account_sync_deliveries(client_id,created_at,id);
CREATE INDEX ix_sync_undelivered_history ON account_sync_deliveries(created_at,id)
    WHERE delivered_at IS NULL;
CREATE INDEX ix_account_sync_deliveries_pending_client ON account_sync_deliveries(client_id)
WHERE delivered_at IS NULL AND cancelled_at IS NULL AND expired_at IS NULL;
CREATE INDEX ix_sync_priority ON account_sync_deliveries ((resync_id IS NOT NULL),next_attempt_at)
    WHERE delivered_at IS NULL AND cancelled_at IS NULL AND expired_at IS NULL;
CREATE INDEX ix_sync_resync_pending ON account_sync_deliveries (client_id,expires_at)
    WHERE resync_id IS NOT NULL AND delivered_at IS NULL AND cancelled_at IS NULL AND expired_at IS NULL;

-- ============================================================
-- Organization application admission and history
-- ============================================================

CREATE TABLE tenant_app_grants (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    app_id uuid NOT NULL REFERENCES apps(id),
    PRIMARY KEY (tenant_id,app_id)
);
CREATE INDEX ix_tenant_app_grants_app ON tenant_app_grants(app_id,tenant_id);

-- One current application admission request per organization and app.
CREATE TABLE tenant_app_requests (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    requested_by uuid NOT NULL REFERENCES users(id),
    status text NOT NULL CHECK (status IN ('pending','approved','rejected','withdrawn')),
    reviewed_by uuid REFERENCES users(id),
    reviewed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    request_id uuid NOT NULL DEFAULT uuidv7(),
    PRIMARY KEY(tenant_id,app_id),
    request_note text NOT NULL DEFAULT '' CHECK(length(request_note)<=500),
    reason text NOT NULL DEFAULT '' CHECK(length(reason)<=500)
);
CREATE INDEX ix_tenant_app_requests_pending ON tenant_app_requests(updated_at)
    WHERE status='pending';
CREATE INDEX ix_tenant_app_requests_app ON tenant_app_requests(app_id);
CREATE INDEX ix_tenant_app_requests_requested_by ON tenant_app_requests (requested_by);

-- Never delete or reset a counter when the corresponding grant disappears.
CREATE TABLE tenant_app_epochs (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    app_id uuid NOT NULL REFERENCES apps(id),
    epoch bigint NOT NULL CONSTRAINT ck_tenant_app_epoch CHECK (epoch > 0),
    PRIMARY KEY (tenant_id,app_id)
);

-- Global and per-application epochs advance independently.
CREATE FUNCTION pero_tenant_version(global_epoch bigint, pair_epoch bigint) RETURNS bigint
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT global_epoch + COALESCE(pair_epoch,0)
$$;

CREATE TABLE tenant_app_history (
    app_id uuid NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (app_id, tenant_id, user_id)
);

CREATE INDEX ix_tenant_app_history_tenant_user
    ON tenant_app_history(tenant_id,user_id,app_id);

CREATE INDEX ix_tenant_app_history_user_app
    ON tenant_app_history(user_id,app_id,tenant_id);

-- Personal workspaces are initialized atomically with new users.

CREATE FUNCTION pero_create_personal_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE tid uuid;
BEGIN
    -- Workspace metadata is visible to clients without the profile scope.
    INSERT INTO tenants(kind,name,owner_user_id) VALUES ('personal','Personal workspace',NEW.id)
        RETURNING id INTO tid;
    INSERT INTO tenant_members(tenant_id,user_id,role) VALUES(tid, NEW.id, 'owner');
    RETURN NEW;
END $$;

CREATE TRIGGER tg_pero_personal_tenant AFTER INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION pero_create_personal_tenant();

-- Admission history is recorded before downstream notification triggers.
-- Plan for the supplied scope so row-level triggers can use the lookup indexes.

-- Scope-specific checks validate the target tenant themselves. Sync triggers also
-- need to see an activated organization source just after its last membership ends.
CREATE VIEW app_access_terms AS
SELECT user_id,app_id,require_mfa,token_version,created_at,updated_at,direct_granted_at,reminder_id,
       CASE WHEN direct_expires_at IS NULL OR direct_expires_at>statement_timestamp()
            THEN direct_source END AS direct_source,
       CASE WHEN direct_expires_at>statement_timestamp() THEN direct_expires_at END AS direct_expires_at,
       organization_activated,access_revision,
       CASE WHEN explicit_until>statement_timestamp() THEN explicit_until END AS explicit_until,
       CASE WHEN explicit_until<=statement_timestamp() AND NOT organization_activated
            THEN 'disabled'::common_status ELSE status END AS status,
       CASE WHEN explicit_until<=statement_timestamp()
            THEN CASE WHEN organization_activated THEN 'organization' ELSE 'none' END
            ELSE admission_origin END AS admission_origin, inbox_reminded_until
FROM user_app_access;

CREATE FUNCTION pero_organization_eligible(p_user uuid, p_app uuid) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM apps a
        JOIN tenant_members m ON m.user_id=p_user AND m.status='active'
        JOIN tenants t ON t.id=m.tenant_id AND t.kind='organization' AND t.status='active'
        WHERE a.id=p_app AND a.status='active' AND a.organization_auto_access
          AND a.tenant_mode IN ('organization','both')
          AND (a.organization_access='open' OR EXISTS (
              SELECT 1 FROM tenant_app_grants g WHERE g.tenant_id=t.id AND g.app_id=a.id))
    )
$$;

-- Activation survives a temporary loss of eligibility, but does not grant access on its own.
CREATE VIEW effective_user_app_access AS
SELECT v.user_id,v.app_id,v.require_mfa,v.token_version,v.created_at,v.updated_at,
       v.direct_source,v.direct_granted_at,v.direct_expires_at,v.reminder_id,
       v.organization_activated,v.access_revision,v.explicit_until,o.eligible AS organization_eligible,
       CASE WHEN v.admission_origin='organization' AND NOT o.eligible
            THEN 'disabled'::common_status ELSE v.status END AS status,
       CASE WHEN v.admission_origin='organization' AND NOT o.eligible
            THEN 'none' ELSE v.admission_origin END AS admission_origin, v.inbox_reminded_until
FROM app_access_terms v
CROSS JOIN LATERAL (
    SELECT v.organization_activated AND pero_organization_eligible(v.user_id,v.app_id) AS eligible
) o;

CREATE VIEW access_group_sources AS
SELECT m.user_id, a.app_id, g.id AS group_id, g.name,
       LEAST(COALESCE(m.expires_at,'infinity'),COALESCE(a.expires_at,'infinity')) AS deadline
FROM access_group_members m JOIN access_group_apps a USING(group_id)
JOIN access_groups g ON g.id=m.group_id
WHERE g.status='active' AND (m.expires_at IS NULL OR m.expires_at>statement_timestamp())
    AND (a.expires_at IS NULL OR a.expires_at>statement_timestamp());

-- Reuse the caller's live grant. STRICT skips applications with no matching row.
-- Only super administrators can see group names.

CREATE FUNCTION pero_access_summary(v effective_user_app_access,show_groups boolean)
RETURNS jsonb LANGUAGE sql STABLE STRICT AS $$
    SELECT jsonb_build_object(
        'revision',v.access_revision,
        'origin',CASE WHEN v.status='disabled' AND v.admission_origin='explicit'
                      THEN 'blocked' ELSE v.admission_origin END,
        'until',v.explicit_until,
        'organization',v.organization_eligible,
        'direct',v.direct_source,
        'direct_until',v.direct_expires_at,
        'groups',COALESCE((SELECT jsonb_agg(jsonb_build_object('name',CASE WHEN show_groups THEN name END,
                        'until',NULLIF(deadline,'infinity')) ORDER BY deadline,group_id)
            FROM access_group_sources g WHERE g.user_id=v.user_id AND g.app_id=v.app_id),'[]'))
$$;

-- Called under the policy lock, in app/user order. Only writes traverse the source graph.
-- A disabled explicit row is a veto. A disabled 'none' row may be granted again.
CREATE FUNCTION pero_reconcile_access(p_user uuid, p_app uuid) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    prev user_app_access%ROWTYPE;
    deadline timestamptz;
    org boolean;
    lost boolean;
    partial_loss boolean;
BEGIN
    SELECT * INTO prev FROM user_app_access WHERE user_id=p_user AND app_id=p_app FOR UPDATE;
    IF prev.status='disabled' AND prev.admission_origin='explicit' THEN
        -- Group changes affect what an unblock would restore, even while the veto holds.
        UPDATE user_app_access SET access_revision=access_revision+1, updated_at=clock_timestamp()
        WHERE user_id=p_user AND app_id=p_app;
        RETURN;
    END IF;
    SELECT max(s.deadline) INTO deadline FROM access_group_sources s
      WHERE s.user_id=p_user AND s.app_id=p_app;
    IF prev.direct_source IS NOT NULL
       AND (prev.direct_expires_at IS NULL OR prev.direct_expires_at>statement_timestamp()) THEN
        deadline := GREATEST(deadline,COALESCE(prev.direct_expires_at,'infinity'));
    END IF;
    IF prev.user_id IS NULL THEN
        IF deadline IS NOT NULL THEN
            INSERT INTO user_app_access(user_id,app_id,direct_source,direct_granted_at,explicit_until)
            VALUES(p_user,p_app,NULL,NULL,NULLIF(deadline,'infinity'));
        END IF;
        RETURN;
    END IF;
    org := prev.organization_activated;
    -- A grant can arrive before the expiry worker. Persist the gap so the
    -- membership and tenant sync triggers observe both transitions.
    IF prev.explicit_until <= statement_timestamp() THEN
        INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status,details)
        VALUES ('00000000-0000-0000-0000-000000000000','system/access-expiry','app.access.expired',
                p_app::text||'/'||p_user::text,'success',200,jsonb_build_object('until',prev.explicit_until));
        IF deadline IS NOT NULL THEN
            UPDATE user_app_access SET
                status=CASE WHEN org THEN 'active' ELSE 'disabled' END::common_status,
                admission_origin=CASE WHEN org THEN 'organization' ELSE 'none' END,
                explicit_until=NULL
            WHERE user_id=p_user AND app_id=p_app;
        END IF;
    END IF;
    lost := prev.status='active' AND prev.admission_origin='explicit'
        AND (deadline IS NULL OR COALESCE(prev.explicit_until<=statement_timestamp(),false));
    partial_loss := lost AND org AND pero_organization_eligible(p_user,p_app);
    UPDATE user_app_access SET
        status=CASE WHEN deadline IS NOT NULL OR org THEN 'active' ELSE 'disabled' END::common_status,
        admission_origin=CASE WHEN deadline IS NOT NULL THEN 'explicit' WHEN org THEN 'organization' ELSE 'none' END,
        organization_activated=org, explicit_until=NULLIF(deadline,'infinity'),
        token_version=token_version+(lost AND NOT partial_loss)::int,
        access_revision=access_revision+1, updated_at=clock_timestamp()
    WHERE user_id=p_user AND app_id=p_app;
    IF NOT lost THEN RETURN; END IF;

    -- Full loss already retires every device via app_backchannel_logout. On fallback
    -- keep other spaces on the same browser and retire only personal client sessions.
    IF partial_loss THEN
        PERFORM id FROM app_sessions WHERE user_id=p_user AND app_id=p_app AND revoked_at IS NULL
            ORDER BY id FOR UPDATE;
        UPDATE client_sessions c SET revoked_at=clock_timestamp(),revoke_reason='personal_access_ended'
        FROM app_sessions d, tenants t WHERE d.id=c.app_session_id AND d.user_id=p_user AND d.app_id=p_app
            AND t.id=c.tenant_id AND t.kind='personal' AND c.revoked_at IS NULL;
        UPDATE app_sessions d SET revoked_at=clock_timestamp(),revoke_reason='personal_access_ended'
        WHERE d.user_id=p_user AND d.app_id=p_app AND d.revoked_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM client_sessions c WHERE c.app_session_id=d.id AND c.revoked_at IS NULL);
    END IF;
    DELETE FROM authorization_codes WHERE user_id=p_user AND app_id=p_app
        AND (NOT partial_loss OR tenant_id IN (SELECT id FROM tenants WHERE owner_user_id=p_user AND kind='personal'));
END $$;

CREATE FUNCTION pero_record_tenant_app_history(
    p_app uuid DEFAULT NULL, p_user uuid DEFAULT NULL, p_tenant uuid DEFAULT NULL
) RETURNS void LANGUAGE plpgsql SET plan_cache_mode = force_custom_plan AS $$
BEGIN
    INSERT INTO tenant_app_history(app_id,tenant_id,user_id)
    SELECT a.app_id,t.id,a.user_id
    FROM app_access_terms a
    JOIN apps app ON app.id=a.app_id
    JOIN users u ON u.id=a.user_id
    JOIN tenant_members m ON m.user_id=a.user_id
    JOIN tenants t ON t.id=m.tenant_id
    WHERE (p_app IS NULL OR a.app_id=p_app)
      AND (p_user IS NULL OR a.user_id=p_user)
      AND (p_tenant IS NULL OR t.id=p_tenant)
      AND NOT app.system AND app.status='active' AND a.status='active'
      AND u.status='active' AND u.deleted_at IS NULL
      AND t.status='active' AND m.status='active'
      AND (app.tenant_mode='both' OR app.tenant_mode=t.kind)
      AND (a.admission_origin='explicit' OR (
          a.admission_origin='organization' AND app.organization_auto_access AND t.kind='organization'))
      AND (t.kind='personal' OR app.organization_access='open'
           OR EXISTS (SELECT 1 FROM tenant_app_grants g
                      WHERE g.tenant_id=t.id AND g.app_id=app.id))
    ON CONFLICT DO NOTHING;
END $$;

CREATE FUNCTION pero_track_tenant_app_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    CASE TG_TABLE_NAME
        WHEN 'user_app_access' THEN
            IF TG_OP='INSERT' OR (OLD.status,OLD.admission_origin)
                    IS DISTINCT FROM (NEW.status,NEW.admission_origin) THEN
                PERFORM pero_record_tenant_app_history(NEW.app_id, NEW.user_id, NULL);
            END IF;
        WHEN 'tenant_members' THEN
            PERFORM pero_record_tenant_app_history(NULL, NEW.user_id, NEW.tenant_id);
        WHEN 'tenants' THEN
            PERFORM pero_record_tenant_app_history(NULL, NULL, NEW.id);
        WHEN 'apps' THEN
            PERFORM pero_record_tenant_app_history(NEW.id, NULL, NULL);
        WHEN 'tenant_app_grants' THEN
            PERFORM pero_record_tenant_app_history(NEW.app_id, NULL, NEW.tenant_id);
        WHEN 'users' THEN
            PERFORM pero_record_tenant_app_history(NULL, NEW.id, NULL);
    END CASE;
    RETURN NEW;
END $$;

CREATE TRIGGER aa_tenant_app_history_access
    AFTER INSERT OR UPDATE OF status,admission_origin ON user_app_access
    FOR EACH ROW EXECUTE FUNCTION pero_track_tenant_app_history();

CREATE TRIGGER aa_tenant_app_history_member
    AFTER INSERT OR UPDATE OF status ON tenant_members
    FOR EACH ROW EXECUTE FUNCTION pero_track_tenant_app_history();

CREATE TRIGGER aa_tenant_app_history_tenant
    AFTER UPDATE OF status ON tenants
    FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status AND NEW.status='active')
    EXECUTE FUNCTION pero_track_tenant_app_history();

CREATE TRIGGER aa_tenant_app_history_app
    AFTER UPDATE OF status,tenant_mode,organization_access,organization_auto_access ON apps
    FOR EACH ROW
    WHEN (NOT NEW.system AND NEW.status='active'
          AND (OLD.status,OLD.tenant_mode,OLD.organization_access,OLD.organization_auto_access)
              IS DISTINCT FROM
              (NEW.status,NEW.tenant_mode,NEW.organization_access,NEW.organization_auto_access))
    EXECUTE FUNCTION pero_track_tenant_app_history();

CREATE TRIGGER aa_tenant_app_history_grant
    AFTER INSERT ON tenant_app_grants
    FOR EACH ROW EXECUTE FUNCTION pero_track_tenant_app_history();

CREATE TRIGGER aa_tenant_app_history_user
    AFTER UPDATE OF status,deleted_at ON users
    FOR EACH ROW EXECUTE FUNCTION pero_track_tenant_app_history();

-- Account synchronization and tenant membership notifications.

CREATE FUNCTION enqueue_account_sync() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE event_kind text;
BEGIN
    IF OLD.deleted_at IS NOT NULL THEN RETURN NEW; END IF;
    event_kind := CASE WHEN NEW.deleted_at IS NOT NULL THEN 'account.deleted'
                       WHEN OLD.status IS DISTINCT FROM NEW.status THEN 'account.status_changed'
                       ELSE 'account.updated' END;
    INSERT INTO account_sync_deliveries(client_id,user_id,kind,endpoint)
    SELECT c.id,NEW.id,event_kind,c.account_sync_uri
    FROM user_app_access a JOIN oauth_clients c ON c.app_id=a.app_id
    WHERE a.user_id=NEW.id AND c.status='active' AND c.account_sync_uri IS NOT NULL FOR SHARE OF c;

    IF (OLD.status,OLD.deleted_at) IS DISTINCT FROM (NEW.status,NEW.deleted_at) THEN
        INSERT INTO account_sync_deliveries(client_id,user_id,tenant_id,kind,endpoint)
        SELECT c.id,NEW.id,h.tenant_id,'tenant.membership.changed',c.account_sync_uri
        FROM tenant_app_history h
        JOIN oauth_clients c ON c.app_id=h.app_id
        JOIN apps app ON app.id=h.app_id
        WHERE h.user_id=NEW.id AND NOT app.system
          AND c.status='active' AND c.account_sync_uri IS NOT NULL;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER user_account_sync AFTER UPDATE ON users
FOR EACH ROW WHEN (
    (OLD.username,OLD.nickname,OLD.avatar_url,OLD.email,OLD.email_verified_at,
     OLD.phone,OLD.phone_verified_at,OLD.status,OLD.deleted_at) IS DISTINCT FROM
    (NEW.username,NEW.nickname,NEW.avatar_url,NEW.email,NEW.email_verified_at,
     NEW.phone,NEW.phone_verified_at,NEW.status,NEW.deleted_at)
) EXECUTE FUNCTION enqueue_account_sync();

CREATE FUNCTION enqueue_membership_sync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' AND (OLD.status,OLD.admission_origin)
        IS NOT DISTINCT FROM (NEW.status,NEW.admission_origin) THEN
        RETURN NEW;
    END IF;
    INSERT INTO account_sync_deliveries(client_id,user_id,kind,endpoint)
    SELECT c.id,NEW.user_id,
           CASE WHEN TG_OP='UPDATE' AND OLD.status IS NOT DISTINCT FROM NEW.status
                THEN 'sync.requested'
                WHEN NEW.status='active' THEN 'membership.granted'
                ELSE 'membership.revoked' END,
           c.account_sync_uri
    FROM oauth_clients c
    WHERE c.app_id=NEW.app_id AND c.status='active' AND c.account_sync_uri IS NOT NULL;

    INSERT INTO account_sync_deliveries(client_id,user_id,tenant_id,kind,endpoint)
    SELECT c.id,NEW.user_id,h.tenant_id,'tenant.membership.changed',c.account_sync_uri
    FROM tenant_app_history h
    JOIN oauth_clients c ON c.app_id=h.app_id
    WHERE h.app_id=NEW.app_id AND h.user_id=NEW.user_id
      AND c.status='active' AND c.account_sync_uri IS NOT NULL;
    RETURN NEW;
END $$;

CREATE TRIGGER membership_account_sync
    AFTER INSERT OR UPDATE OF status,admission_origin ON user_app_access
    FOR EACH ROW EXECUTE FUNCTION enqueue_membership_sync();

CREATE FUNCTION configure_account_sync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' AND (OLD.account_sync_uri,OLD.scopes,OLD.status)
        IS NOT DISTINCT FROM (NEW.account_sync_uri,NEW.scopes,NEW.status) THEN RETURN NEW; END IF;

    UPDATE account_sync_deliveries SET cancelled_at=now(),lease_id=NULL,leased_until=NULL
    WHERE client_id=NEW.id AND delivered_at IS NULL AND cancelled_at IS NULL AND expired_at IS NULL;

    IF NEW.status='active' AND NEW.account_sync_uri IS NOT NULL THEN
        INSERT INTO account_sync_deliveries(client_id,user_id,kind,endpoint)
        SELECT NEW.id,a.user_id,'sync.requested',NEW.account_sync_uri
        FROM user_app_access a WHERE a.app_id=NEW.app_id;

        INSERT INTO account_sync_deliveries(client_id,user_id,tenant_id,kind,endpoint)
        SELECT NEW.id,h.user_id,h.tenant_id,'tenant.membership.changed',NEW.account_sync_uri
        FROM tenant_app_history h WHERE h.app_id=NEW.app_id;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER client_account_sync AFTER INSERT OR UPDATE OF account_sync_uri,scopes,status ON oauth_clients
FOR EACH ROW EXECUTE FUNCTION configure_account_sync();

CREATE FUNCTION enqueue_app_account_sync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO account_sync_deliveries(client_id,user_id,kind,endpoint)
    SELECT c.id,a.user_id,'sync.requested',c.account_sync_uri
    FROM user_app_access a JOIN oauth_clients c ON c.app_id=a.app_id
    WHERE a.app_id=NEW.id AND c.status='active' AND c.account_sync_uri IS NOT NULL FOR SHARE OF c;

    INSERT INTO account_sync_deliveries(client_id,user_id,tenant_id,kind,endpoint)
    SELECT c.id,h.user_id,h.tenant_id,'tenant.membership.changed',c.account_sync_uri
    FROM tenant_app_history h JOIN oauth_clients c ON c.app_id=h.app_id
    WHERE h.app_id=NEW.id AND c.status='active' AND c.account_sync_uri IS NOT NULL;
    RETURN NEW;
END $$;

CREATE TRIGGER app_account_sync
    AFTER UPDATE OF status,tenant_mode,organization_access,organization_auto_access ON apps
    FOR EACH ROW
    WHEN ((OLD.status,OLD.tenant_mode,OLD.organization_access,OLD.organization_auto_access)
          IS DISTINCT FROM
          (NEW.status,NEW.tenant_mode,NEW.organization_access,NEW.organization_auto_access))
    EXECUTE FUNCTION enqueue_app_account_sync();

CREATE FUNCTION enqueue_tenant_membership_sync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' AND (OLD.status,OLD.auth_version)
        IS NOT DISTINCT FROM (NEW.status,NEW.auth_version) THEN RETURN NEW; END IF;

    INSERT INTO account_sync_deliveries(client_id,user_id,tenant_id,kind,endpoint)
    SELECT c.id,NEW.user_id,NEW.tenant_id,'tenant.membership.changed',c.account_sync_uri
    FROM tenant_app_history h
    JOIN oauth_clients c ON c.app_id=h.app_id
    WHERE h.user_id=NEW.user_id AND h.tenant_id=NEW.tenant_id
      AND c.status='active' AND c.account_sync_uri IS NOT NULL;

    IF TG_OP='INSERT' OR OLD.status IS DISTINCT FROM NEW.status THEN
        INSERT INTO account_sync_deliveries(client_id,user_id,kind,endpoint)
        SELECT c.id,h.user_id,'sync.requested',c.account_sync_uri
        FROM tenant_app_history h
        JOIN tenants t ON t.id=h.tenant_id
        JOIN app_access_terms a ON a.app_id=h.app_id AND a.user_id=h.user_id
        JOIN apps app ON app.id=a.app_id
        JOIN oauth_clients c ON c.app_id=a.app_id
        WHERE h.user_id=NEW.user_id AND h.tenant_id=NEW.tenant_id
          AND t.kind='organization' AND a.admission_origin='organization'
          AND a.status='active' AND app.organization_auto_access
          AND c.status='active' AND c.account_sync_uri IS NOT NULL;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER tenant_membership_sync AFTER INSERT OR UPDATE OF status,auth_version ON tenant_members
FOR EACH ROW EXECUTE FUNCTION enqueue_tenant_membership_sync();

-- Clients with tenant history also see its total active member count. When the
-- changed member is outside their history, send one refresh hint using a member
-- they already know. The normal membership trigger handles all other clients.
CREATE FUNCTION enqueue_tenant_member_count_sync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (TG_OP = 'INSERT' AND NEW.status <> 'active') OR
       (TG_OP = 'UPDATE' AND (OLD.status = 'active') = (NEW.status = 'active')) THEN
        RETURN NEW;
    END IF;

    INSERT INTO account_sync_deliveries (client_id, user_id, tenant_id, kind, endpoint)
    SELECT c.id, visible.user_id, NEW.tenant_id, 'tenant.membership.changed', c.account_sync_uri
    FROM (
        SELECT DISTINCT ON (h.app_id) h.app_id, h.user_id
        FROM tenant_app_history h
        WHERE h.tenant_id = NEW.tenant_id
        ORDER BY h.app_id, h.user_id
    ) visible
    JOIN oauth_clients c ON c.app_id = visible.app_id
    WHERE c.status = 'active' AND c.account_sync_uri IS NOT NULL
      AND NOT EXISTS (
          SELECT 1 FROM tenant_app_history h
          WHERE h.app_id = visible.app_id AND h.tenant_id = NEW.tenant_id AND h.user_id = NEW.user_id
      );
    RETURN NEW;
END $$;

CREATE TRIGGER tenant_member_count_sync AFTER INSERT OR UPDATE OF status ON tenant_members
    FOR EACH ROW EXECUTE FUNCTION enqueue_tenant_member_count_sync();

CREATE FUNCTION enqueue_tenant_status_sync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (OLD.status,OLD.auth_version,OLD.name,OLD.max_members)
        IS NOT DISTINCT FROM
       (NEW.status,NEW.auth_version,NEW.name,NEW.max_members) THEN RETURN NEW; END IF;

    INSERT INTO account_sync_deliveries(client_id,user_id,tenant_id,kind,endpoint)
    SELECT c.id,h.user_id,NEW.id,'tenant.membership.changed',c.account_sync_uri
    FROM tenant_app_history h
    JOIN oauth_clients c ON c.app_id=h.app_id
    WHERE h.tenant_id=NEW.id AND c.status='active'
      AND c.account_sync_uri IS NOT NULL;

    -- Organization app-grant changes also advance the tenant authorization epoch.
    IF NEW.kind='organization' AND (OLD.status,OLD.auth_version)
        IS DISTINCT FROM (NEW.status,NEW.auth_version) THEN
        INSERT INTO account_sync_deliveries(client_id,user_id,kind,endpoint)
        SELECT c.id,h.user_id,'sync.requested',c.account_sync_uri
        FROM tenant_app_history h
        JOIN app_access_terms a ON a.app_id=h.app_id AND a.user_id=h.user_id
        JOIN apps app ON app.id=a.app_id
        JOIN oauth_clients c ON c.app_id=a.app_id
        WHERE h.tenant_id=NEW.id AND a.admission_origin='organization'
          AND a.status='active' AND app.organization_auto_access
          AND c.status='active' AND c.account_sync_uri IS NOT NULL;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER tenant_status_sync
    AFTER UPDATE OF status, auth_version, name, max_members ON tenants
    FOR EACH ROW
    WHEN ((OLD.status, OLD.auth_version, OLD.name, OLD.max_members)
          IS DISTINCT FROM
          (NEW.status, NEW.auth_version, NEW.name, NEW.max_members))
    EXECUTE FUNCTION enqueue_tenant_status_sync();

-- ============================================================
-- Device authorizations and service token revocation
-- ============================================================

CREATE TABLE revoked_service_tokens (
    jti uuid PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_revoked_service_tokens_expiry ON revoked_service_tokens(expires_at);
CREATE INDEX ix_revoked_service_tokens_client ON revoked_service_tokens(client_id);

CREATE TABLE device_authorizations (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    client_id uuid NOT NULL,
    app_id uuid NOT NULL,
    CONSTRAINT fk_device_client_app FOREIGN KEY (client_id,app_id) REFERENCES oauth_clients(id,app_id) ON DELETE CASCADE,
    client_version bigint NOT NULL,
    scopes text[] NOT NULL CHECK (cardinality(scopes)>0 AND array_position(scopes,NULL) IS NULL
                                  AND NOT (''=ANY(scopes))),
    device_code_hash bytea NOT NULL UNIQUE CHECK (octet_length(device_code_hash)=32),
    user_code_mac bytea NOT NULL UNIQUE CHECK (octet_length(user_code_mac)=32),
    -- Client validation may wait on a policy lock before the code is issued.
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT statement_timestamp()+interval '600 seconds' CHECK(expires_at>created_at),
    next_poll_at timestamptz NOT NULL DEFAULT statement_timestamp()+interval '5 seconds',
    interval_seconds integer NOT NULL DEFAULT 5 CHECK (interval_seconds>=5),
    status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','denied','consumed','expired')),
    user_id uuid REFERENCES users(id) ON DELETE CASCADE,
    approval_session_id uuid REFERENCES sso_sessions(id) ON DELETE CASCADE,
    tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
    tenant_version bigint,
    tenant_member_version bigint,
    access_version bigint,
    access_until timestamptz,
    evict_app_session_id uuid,
    decided_at timestamptz,
    consumed_at timestamptz,
    issued_client_session_id uuid,
    CONSTRAINT ck_device_decision CHECK ((status='pending')=(decided_at IS NULL)),
    -- A denied/expired request can have been approved before invalidation.
    CONSTRAINT ck_device_approval CHECK (
        (status NOT IN ('approved','consumed') AND
         num_nonnulls(user_id,approval_session_id,tenant_id,tenant_version,tenant_member_version,
                      access_version,access_until,evict_app_session_id)=0)
        OR (status<>'pending' AND user_id IS NOT NULL AND approval_session_id IS NOT NULL
            AND tenant_id IS NOT NULL AND tenant_version IS NOT NULL
            AND tenant_member_version IS NOT NULL AND access_version IS NOT NULL)),
    CONSTRAINT ck_device_consumption CHECK ((status='consumed')=(consumed_at IS NOT NULL) AND
           (status='consumed')=(issued_client_session_id IS NOT NULL))
) WITH (fillfactor=80); -- Leave room for HOT updates of next_poll_at and interval_seconds.
CREATE INDEX ix_device_expiry ON device_authorizations(expires_at);
CREATE INDEX ix_device_client ON device_authorizations(client_id);
CREATE INDEX ix_device_approval ON device_authorizations(approval_session_id) WHERE approval_session_id IS NOT NULL;
CREATE INDEX ix_device_app ON device_authorizations(app_id,expires_at) WHERE status IN ('pending','approved');
CREATE INDEX ix_device_user ON device_authorizations(user_id) WHERE user_id IS NOT NULL;
CREATE INDEX ix_device_tenant ON device_authorizations(tenant_id) WHERE tenant_id IS NOT NULL;

CREATE FUNCTION invalidate_device_requests() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE device_authorizations SET status='denied',decided_at=COALESCE(decided_at,clock_timestamp())
    WHERE app_id=NEW.id AND status IN ('pending','approved') AND expires_at>statement_timestamp();
    NEW.service_token_version := OLD.service_token_version+1;
    RETURN NEW;
END $$;
CREATE TRIGGER invalidate_device_requests BEFORE UPDATE OF status ON apps
    FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status)
    EXECUTE FUNCTION invalidate_device_requests();

-- Organization fallback preserves token_version. Retire personal approvals
-- alongside personal authorization codes, even if access is granted again.
CREATE FUNCTION invalidate_personal_device_approvals() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE device_authorizations d SET status='denied'
    FROM tenants t
    WHERE d.user_id=NEW.user_id AND d.app_id=NEW.app_id AND d.status='approved'
      AND t.id=d.tenant_id AND t.kind='personal' AND d.expires_at>statement_timestamp();
    RETURN NEW;
END $$;
CREATE TRIGGER invalidate_personal_device_approvals AFTER UPDATE OF admission_origin ON user_app_access
    FOR EACH ROW WHEN (OLD.admission_origin='explicit' AND NEW.admission_origin='organization')
    EXECUTE FUNCTION invalidate_personal_device_approvals();

-- ============================================================
-- Application portal and account inbox
-- ============================================================

CREATE TABLE user_portal_apps (
    user_id uuid NOT NULL,
    app_id uuid NOT NULL,
    favorited_at timestamptz,
    last_opened_at timestamptz,
    PRIMARY KEY (user_id,app_id),
    FOREIGN KEY (user_id,app_id) REFERENCES user_app_access ON DELETE CASCADE,
    CONSTRAINT ck_portal_preference CHECK (favorited_at IS NOT NULL OR last_opened_at IS NOT NULL)
);
CREATE INDEX ix_portal_opened ON user_portal_apps(last_opened_at) WHERE last_opened_at IS NOT NULL;

CREATE TABLE portal_categories (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name citext NOT NULL UNIQUE CHECK (length(name::text) BETWEEN 1 AND 40 AND btrim(name::text)=name::text),
    enabled boolean NOT NULL DEFAULT true,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0)
);
CREATE TABLE app_portal_settings (
    app_id uuid PRIMARY KEY REFERENCES apps ON DELETE CASCADE,
    category_id uuid REFERENCES portal_categories,
    launch_client_id uuid,
    notice text,
    notice_from timestamptz,
    notice_until timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    CONSTRAINT fk_portal_client FOREIGN KEY (launch_client_id,app_id) REFERENCES oauth_clients(id,app_id),
    CONSTRAINT ck_portal_notice CHECK (
        (notice IS NULL AND notice_from IS NULL AND notice_until IS NULL) OR
        (notice IS NOT NULL AND length(btrim(notice)) BETWEEN 1 AND 300 AND notice_from IS NOT NULL AND notice_until IS NOT NULL AND notice_from < notice_until))
);
CREATE INDEX ix_portal_category ON app_portal_settings(category_id) WHERE category_id IS NOT NULL;

-- Row present with a NULL tenant means that the space was physically removed.
-- Even when only one other space remains, require a deliberate switch or reset.
CREATE TABLE user_portal_spaces (
    user_id uuid NOT NULL,
    app_id uuid NOT NULL,
    tenant_id uuid REFERENCES tenants ON DELETE SET NULL,
    PRIMARY KEY (user_id,app_id),
    CONSTRAINT fk_portal_access FOREIGN KEY (user_id,app_id) REFERENCES user_app_access ON DELETE CASCADE
);
CREATE INDEX ix_portal_tenant ON user_portal_spaces(tenant_id);

-- A disabled grant loses its favorite and history. An explicit block
-- also clears the default space, even if the access had already expired.
CREATE FUNCTION clear_access_preferences() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status='disabled' THEN
        DELETE FROM user_portal_apps WHERE user_id=NEW.user_id AND app_id=NEW.app_id;
        IF NEW.admission_origin='explicit' THEN
            DELETE FROM user_portal_spaces WHERE user_id=NEW.user_id AND app_id=NEW.app_id;
        END IF;
    END IF;
    NEW.inbox_reminded_until := NULL;
    RETURN NEW;
END $$;
CREATE TRIGGER clear_access_preferences BEFORE UPDATE OF status,admission_origin,explicit_until ON user_app_access
    FOR EACH ROW WHEN (
        (NEW.status='disabled' AND (OLD.status='active' OR NEW.admission_origin='explicit'))
        OR (OLD.inbox_reminded_until IS NOT NULL AND NEW.explicit_until IS NULL)
    ) EXECUTE FUNCTION clear_access_preferences();

-- Store event references only. Never copy delivery payloads or contact information.
CREATE TABLE inbox_messages (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    kind text NOT NULL,
    event_id uuid,
    app_id uuid REFERENCES apps ON DELETE CASCADE,
    tenant_id uuid REFERENCES tenants ON DELETE CASCADE,
    deadline timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    read_at timestamptz,
    archived_at timestamptz,
    CONSTRAINT ck_inbox_archive_read CHECK (archived_at IS NULL OR read_at IS NOT NULL),
    published_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    CONSTRAINT ck_inbox_subject CHECK (
        CASE
            WHEN kind='tenant_invitation' THEN
                event_id IS NOT NULL AND tenant_id IS NOT NULL AND app_id IS NULL AND deadline IS NULL
            WHEN kind IN ('app_request_approved','app_request_rejected') THEN
                event_id IS NOT NULL AND tenant_id IS NULL AND app_id IS NOT NULL AND deadline IS NULL
            WHEN kind IN ('tenant_app_approved','tenant_app_rejected','tenant_app_suggested') THEN
                event_id IS NOT NULL AND tenant_id IS NOT NULL AND app_id IS NOT NULL AND deadline IS NULL
            WHEN kind='app_access_expiring' THEN
                event_id IS NULL AND tenant_id IS NULL AND app_id IS NOT NULL AND deadline IS NOT NULL
            ELSE kind IN ('password_changed','password_reset_completed','admin_password_reset',
                          'contact_changed','identity_linked','identity_unlinked','sessions_revoked',
                          'mfa_enabled','mfa_changed','mfa_recovery','passkey_added','passkey_removed')
                 AND event_id IS NULL AND tenant_id IS NULL AND app_id IS NULL AND deadline IS NULL
        END
    )
);

CREATE UNIQUE INDEX ux_inbox_event ON inbox_messages(event_id) WHERE event_id IS NOT NULL;
CREATE UNIQUE INDEX ux_inbox_deadline ON inbox_messages(app_id,user_id,deadline) WHERE deadline IS NOT NULL;
-- One ordered index covers both folders and unfiltered account deletion.
CREATE INDEX ix_inbox_user ON inbox_messages(user_id,(archived_at IS NOT NULL),id DESC);
CREATE INDEX ix_inbox_unread ON inbox_messages(user_id,id DESC) WHERE read_at IS NULL;
CREATE INDEX ix_inbox_created ON inbox_messages(created_at);
CREATE INDEX ix_inbox_app ON inbox_messages(app_id) WHERE app_id IS NOT NULL;
CREATE INDEX ix_inbox_tenant ON inbox_messages(tenant_id) WHERE tenant_id IS NOT NULL;

CREATE INDEX ix_inbox_suggestions ON inbox_messages(tenant_id,app_id,created_at)
    WHERE kind='tenant_app_suggested';

CREATE FUNCTION inbox_invitation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO inbox_messages(user_id,kind,event_id,tenant_id)
    VALUES(NEW.invitee_id,'tenant_invitation',NEW.id,NEW.tenant_id);
    RETURN NEW;
END $$;
CREATE TRIGGER inbox_invitation AFTER INSERT ON tenant_invitations
    FOR EACH ROW WHEN (NEW.status='pending') EXECUTE FUNCTION inbox_invitation();

-- Both normal review and a direct grant may settle a pending organization request.
CREATE FUNCTION inbox_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME='tenant_app_requests' THEN
        INSERT INTO inbox_messages(user_id,kind,event_id,app_id,tenant_id)
        SELECT NEW.requested_by,'tenant_app_'||NEW.status,NEW.request_id,NEW.app_id,NEW.tenant_id
        FROM tenant_members WHERE tenant_id=NEW.tenant_id AND user_id=NEW.requested_by AND status='active';
    ELSE
        INSERT INTO inbox_messages(user_id,kind,event_id,app_id)
        VALUES(NEW.user_id,'app_request_'||NEW.status,NEW.id,NEW.app_id);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER inbox_app_decision AFTER UPDATE OF status ON application_access_requests
    FOR EACH ROW WHEN (OLD.status='pending' AND NEW.status IN ('approved','rejected'))
    EXECUTE FUNCTION inbox_decision();
CREATE TRIGGER inbox_tenant_decision AFTER UPDATE OF status ON tenant_app_requests
    FOR EACH ROW WHEN (OLD.status='pending' AND NEW.status IN ('approved','rejected'))
    EXECUTE FUNCTION inbox_decision();

CREATE VIEW account_messages AS
SELECT m.id,m.user_id,m.kind,m.event_id,m.app_id,m.tenant_id,m.deadline,m.created_at,m.read_at,m.archived_at, m.archived_at IS NOT NULL AS archived, a.name AS app_name, t.name AS tenant_name,
    CASE WHEN m.kind='tenant_invitation' THEN t.status='active' AND EXISTS (
             SELECT 1 FROM tenant_invitations i
             WHERE i.id=m.event_id AND i.invitee_id=m.user_id AND i.tenant_id=m.tenant_id
               AND i.status='pending' AND i.expires_at>statement_timestamp()
         )
         WHEN m.kind='app_access_expiring' THEN a.status='active' AND EXISTS (
             SELECT 1 FROM app_access_terms u
             WHERE u.user_id=m.user_id AND u.app_id=m.app_id AND u.explicit_until=m.deadline AND u.status='active'
         )
         -- A new application replaces the previous row for the same applicant and app.
         WHEN m.kind IN ('app_request_approved','app_request_rejected') THEN EXISTS (
             SELECT 1 FROM application_access_requests r
             WHERE r.id=m.event_id AND r.user_id=m.user_id AND r.app_id=m.app_id
         )
         WHEN m.kind IN ('tenant_app_approved','tenant_app_rejected') THEN EXISTS (
             SELECT 1 FROM tenant_app_requests r
             WHERE r.tenant_id=m.tenant_id AND r.app_id=m.app_id
               AND r.request_id=m.event_id AND r.requested_by=m.user_id
         )
         WHEN m.kind='tenant_app_suggested' THEN a.status='active' AND t.status='active'
            AND a.organization_access='restricted' AND a.tenant_mode<>'personal' AND NOT a.system
            AND m.created_at>statement_timestamp()-interval '7 days'
            AND NOT EXISTS (SELECT 1 FROM tenant_app_grants g WHERE g.tenant_id=m.tenant_id AND g.app_id=m.app_id)
            AND NOT EXISTS (SELECT 1 FROM tenant_app_requests r WHERE r.tenant_id=m.tenant_id AND r.app_id=m.app_id
                AND (r.status='pending' OR r.updated_at>=m.created_at))
         ELSE true END AS current
FROM inbox_messages m
LEFT JOIN apps a ON a.id=m.app_id
LEFT JOIN tenants t ON t.id=m.tenant_id
WHERE m.tenant_id IS NULL OR (t.status<>'deleted' AND
    (m.kind='tenant_invitation' OR EXISTS (
        SELECT 1 FROM tenant_members tm WHERE tm.tenant_id=m.tenant_id AND tm.user_id=m.user_id AND tm.status='active'
           AND (m.kind<>'tenant_app_suggested' OR tm.role='owner')
    )));

-- Visibility changes invalidate any earlier bulk-read confirmation.
CREATE FUNCTION inbox_member_activation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.active_since_xid := pg_current_xact_id();
    RETURN NEW;
END $$;
CREATE TRIGGER inbox_member_activation BEFORE UPDATE OF status ON tenant_members
    FOR EACH ROW WHEN (NEW.status='active' AND OLD.status<>'active')
    EXECUTE FUNCTION inbox_member_activation();

CREATE FUNCTION inbox_visibility_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.inbox_visible_xid := pg_current_xact_id();
    RETURN NEW;
END $$;

CREATE TRIGGER inbox_app_reactivated BEFORE UPDATE OF status ON apps
    FOR EACH ROW WHEN (NEW.status='active' AND OLD.status<>'active')
    EXECUTE FUNCTION inbox_visibility_changed();
CREATE TRIGGER inbox_tenant_reactivated BEFORE UPDATE OF status ON tenants
    FOR EACH ROW WHEN (NEW.status='active' AND OLD.status<>'active')
    EXECUTE FUNCTION inbox_visibility_changed();

CREATE TRIGGER inbox_access_changed BEFORE UPDATE OF explicit_until ON user_app_access
    FOR EACH ROW WHEN (NEW.explicit_until IS NOT NULL AND OLD.explicit_until IS DISTINCT FROM NEW.explicit_until)
    EXECUTE FUNCTION inbox_visibility_changed();

-- ============================================================
-- Organization admission and delivery reconciliation
-- ============================================================

-- The service holds the policy lock, app SHARE, then tenant UPDATE. Issuance
-- holds tenant SHARE through commit. Lock all affected parents in device order
-- before changing children, just as retire_client_context does.
CREATE FUNCTION pero_change_tenant_app_grant(p_tenant uuid, p_app uuid, p_allow boolean)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    reason constant text := 'tenant_app_admission_changed';
BEGIN
    IF p_allow THEN
        INSERT INTO tenant_app_grants(tenant_id,app_id) VALUES(p_tenant,p_app) ON CONFLICT DO NOTHING;
    ELSE
        DELETE FROM tenant_app_grants WHERE tenant_id=p_tenant AND app_id=p_app;
    END IF;
    IF NOT FOUND THEN RETURN; END IF;

    INSERT INTO tenant_app_epochs(tenant_id,app_id,epoch) VALUES(p_tenant,p_app,1)
    ON CONFLICT (tenant_id,app_id) DO UPDATE SET epoch=tenant_app_epochs.epoch+1;

    PERFORM id FROM oauth_clients WHERE app_id=p_app ORDER BY id FOR SHARE;
    PERFORM a.id FROM app_sessions a
    WHERE a.app_id=p_app AND a.revoked_at IS NULL AND EXISTS (
        SELECT 1 FROM client_sessions c WHERE c.app_session_id=a.id
        AND c.tenant_id=p_tenant AND c.revoked_at IS NULL
    ) ORDER BY a.id FOR UPDATE;

    -- The child trigger queues back-channel logout and retires its credentials.
    UPDATE client_sessions c SET revoked_at=clock_timestamp(),revoke_reason=reason
    FROM app_sessions a WHERE a.id=c.app_session_id AND a.app_id=p_app
      AND c.tenant_id=p_tenant AND c.revoked_at IS NULL;
    UPDATE app_sessions a SET revoked_at=clock_timestamp(),revoke_reason=reason
    WHERE a.app_id=p_app AND a.revoked_at IS NULL
      AND EXISTS (SELECT 1 FROM client_sessions c WHERE c.app_session_id=a.id AND c.tenant_id=p_tenant)
      AND NOT EXISTS (SELECT 1 FROM client_sessions c WHERE c.app_session_id=a.id AND c.revoked_at IS NULL);

    -- Also cover codes and refresh tokens without an active client session.
    DELETE FROM authorization_codes WHERE tenant_id=p_tenant AND app_id=p_app;
    UPDATE refresh_tokens SET revoked_at=clock_timestamp(),revoke_reason=reason
    WHERE tenant_id=p_tenant AND app_id=p_app AND revoked_at IS NULL;

    -- The insert trigger has already added newly visible people. Keep former
    -- members in the projection, even when no current eligibility remains.
    INSERT INTO account_sync_deliveries(client_id,user_id,tenant_id,kind,endpoint)
    SELECT c.id,h.user_id,p_tenant,'tenant.membership.changed',c.account_sync_uri
    FROM tenant_app_history h JOIN oauth_clients c ON c.app_id=h.app_id
    WHERE h.app_id=p_app AND h.tenant_id=p_tenant
      AND c.status='active' AND c.account_sync_uri IS NOT NULL;

    -- Read source terms, not effective access: the last eligible organization
    -- may have just disappeared, which is exactly when an account needs sync.
    INSERT INTO account_sync_deliveries(client_id,user_id,kind,endpoint)
    SELECT c.id,h.user_id,'sync.requested',c.account_sync_uri
    FROM tenant_app_history h
    JOIN app_access_terms a ON a.app_id=h.app_id AND a.user_id=h.user_id
    JOIN apps app ON app.id=h.app_id
    JOIN oauth_clients c ON c.app_id=h.app_id
    WHERE h.app_id=p_app AND h.tenant_id=p_tenant
      AND a.admission_origin='organization' AND a.status='active' AND app.organization_auto_access
      AND c.status='active' AND c.account_sync_uri IS NOT NULL;
END $$;

-- A request and its keyset checkpoints survive worker restarts. Completed requests
-- remain idempotent for the same retention window as delivery history.
CREATE TABLE account_resync_jobs (
    id uuid PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    revision bigint NOT NULL,
    status text NOT NULL DEFAULT 'accounts',
    after_user uuid,
    after_tenant uuid,
    accounts bigint NOT NULL DEFAULT 0,
    memberships bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz,
    CONSTRAINT ck_resync_status CHECK (
        (finished_at IS NULL AND status IN ('accounts','memberships')) OR
        (finished_at IS NOT NULL AND status IN ('completed','cancelled'))
    )
);
CREATE UNIQUE INDEX ux_resync_running ON account_resync_jobs(client_id) WHERE finished_at IS NULL;
CREATE INDEX ix_resync_client ON account_resync_jobs(client_id,created_at DESC,id DESC);
CREATE INDEX ix_resync_next ON account_resync_jobs(updated_at,id) WHERE finished_at IS NULL;
CREATE INDEX ix_resync_finished ON account_resync_jobs(finished_at) WHERE finished_at IS NOT NULL;

-- Use a revision instead of copying callback addresses to the job. Switching
-- away and back invalidates both an old confirmation and an unfinished job.
CREATE FUNCTION invalidate_account_resync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.sync_revision := OLD.sync_revision + 1;
    UPDATE account_resync_jobs SET status='cancelled',finished_at=now(),updated_at=now()
    WHERE client_id=OLD.id AND finished_at IS NULL;
    RETURN NEW;
END $$;
CREATE TRIGGER invalidate_account_resync BEFORE UPDATE ON oauth_clients
FOR EACH ROW WHEN ((OLD.account_sync_uri,OLD.account_sync_enabled,OLD.status,OLD.scopes,OLD.type,OLD.app_id)
    IS DISTINCT FROM (NEW.account_sync_uri,NEW.account_sync_enabled,NEW.status,NEW.scopes,NEW.type,NEW.app_id))
EXECUTE FUNCTION invalidate_account_resync();

-- ============================================================
-- Organization invitations and approval history
-- ============================================================

-- Pin unclaimed invitations if the user registers through another flow.
CREATE FUNCTION bind_organization_invitee() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE enrollments SET invited_account=NEW.id,
        status=CASE WHEN status='pending_approval' THEN 'ready' ELSE status END
    WHERE invitation AND email=NEW.email AND organization_role IS NOT NULL AND invited_account IS NULL
        AND status IN ('pending_verification','pending_approval','ready') AND expires_at>statement_timestamp();
    RETURN NEW;
END $$;
CREATE TRIGGER bind_organization_invitee AFTER INSERT OR UPDATE OF email_verified_at ON users
    FOR EACH ROW WHEN (NEW.email IS NOT NULL AND NEW.email_verified_at IS NOT NULL AND NEW.status='active')
    EXECUTE FUNCTION bind_organization_invitee();

-- Losing invitation authority is permanent for a previously issued link.
CREATE FUNCTION invalidate_organization_enrollments() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME='tenant_members' THEN
        IF OLD.role='owner' AND (NEW.status<>'active' OR NEW.role<>'owner') THEN
            DELETE FROM inbox_messages WHERE kind='tenant_app_suggested' AND tenant_id=NEW.tenant_id AND user_id=NEW.user_id;
            UPDATE tenant_app_requests SET status='withdrawn',updated_at=statement_timestamp()
                WHERE tenant_id=NEW.tenant_id AND requested_by=NEW.user_id AND status='pending';
        END IF;
        UPDATE enrollments SET status='revoked'
        WHERE organization_role IS NOT NULL AND tenant_id=NEW.tenant_id
          AND status IN ('pending_verification','pending_approval','ready')
          AND ((invited_by=NEW.user_id AND (NEW.status<>'active' OR NEW.role='member'
               OR (organization_role='admin' AND NEW.role<>'owner')))
            OR (invited_account=NEW.user_id AND NEW.status='removed'));
    ELSIF TG_TABLE_NAME='users' THEN
        UPDATE enrollments SET status='revoked' WHERE organization_role IS NOT NULL
          AND status IN ('pending_verification','pending_approval','ready')
          AND ((invited_account=NEW.id AND (NEW.status<>'active' OR email IS DISTINCT FROM NEW.email))
               OR (invited_by=NEW.id AND NEW.status<>'active'));
    ELSE
        UPDATE enrollments SET status='revoked' WHERE organization_role IS NOT NULL AND tenant_id=NEW.id
          AND status IN ('pending_verification','pending_approval','ready');
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER organization_inviter_changed AFTER UPDATE OF role,status ON tenant_members
    FOR EACH ROW WHEN (OLD.role<>NEW.role OR OLD.status<>NEW.status) EXECUTE FUNCTION invalidate_organization_enrollments();
CREATE TRIGGER organization_recipient_changed AFTER UPDATE OF email,status ON users
    FOR EACH ROW WHEN (OLD.email IS DISTINCT FROM NEW.email OR NEW.status<>'active') EXECUTE FUNCTION invalidate_organization_enrollments();
CREATE TRIGGER organization_deleted AFTER UPDATE OF status ON tenants
    FOR EACH ROW WHEN (NEW.status='deleted') EXECUTE FUNCTION invalidate_organization_enrollments();
CREATE FUNCTION cancel_organization_email() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM notification_outbox WHERE enrollment_id=NEW.id;
    RETURN NEW;
END $$;
CREATE TRIGGER organization_email_cancelled AFTER UPDATE OF status ON enrollments
    FOR EACH ROW WHEN (NEW.organization_role IS NOT NULL AND NEW.status IN ('revoked','expired'))
    EXECUTE FUNCTION cancel_organization_email();

-- One current row can be resubmitted. Preserve the decision before it is
-- replaced, without copying passwords, links or registration addresses.
CREATE TABLE approval_history (
    event_id uuid PRIMARY KEY DEFAULT uuidv7(),
    request_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('registration','organization','join','renew')),
    applicant uuid,
    tenant_id uuid,
    app_id uuid,
    reviewer uuid,
    note text NOT NULL DEFAULT '',
    reason text NOT NULL DEFAULT '',
    status text NOT NULL CHECK(status IN ('approved','rejected','closed')),
    requested_until timestamptz,
    approved_until timestamptz,
    requested_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE INDEX ix_approval_recent ON approval_history(created_at DESC,event_id DESC);
CREATE INDEX ix_approval_app ON approval_history(app_id,created_at DESC,event_id DESC) WHERE kind IN ('join','renew');
CREATE INDEX ix_approval_user ON approval_history(applicant,created_at DESC,event_id DESC);
CREATE INDEX ix_enrollment_approval ON enrollments(created_at,id) WHERE status='pending_approval';

CREATE FUNCTION record_approval() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME='application_access_requests' THEN
        IF NEW.id<>OLD.id THEN
            INSERT INTO approval_history(request_id,kind,applicant,app_id,status,note,requested_until,requested_at)
            VALUES(OLD.id,OLD.intent,OLD.user_id,OLD.app_id,'closed',OLD.request_note,OLD.requested_until,OLD.created_at);
        ELSE
            INSERT INTO approval_history(request_id,kind,applicant,app_id,status,note,reason,reviewer,requested_until,approved_until,requested_at)
            VALUES(OLD.id,OLD.intent,OLD.user_id,OLD.app_id,NEW.status,OLD.request_note,NEW.reason,NEW.decided_by,
                OLD.requested_until,NEW.approved_until,OLD.created_at);
        END IF;
    ELSIF TG_TABLE_NAME='tenant_app_requests' THEN
        INSERT INTO approval_history(request_id,kind,applicant,app_id,tenant_id,status,note,reason,reviewer,requested_at)
        VALUES(OLD.request_id,'organization',OLD.requested_by,OLD.app_id,OLD.tenant_id,
            CASE NEW.status WHEN 'withdrawn' THEN 'closed' ELSE NEW.status END,
            OLD.request_note,NEW.reason,NEW.reviewed_by,OLD.created_at);
    ELSE
        INSERT INTO approval_history(request_id,kind,app_id,tenant_id,status,reason,reviewer,requested_at)
        VALUES(OLD.id,'registration',OLD.app_id,OLD.tenant_id,
            CASE WHEN NEW.status='ready' AND NEW.approved_by IS NOT NULL THEN 'approved'
                 WHEN NEW.status='rejected' THEN 'rejected' ELSE 'closed' END,
            NEW.reason,NEW.approved_by,OLD.created_at);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER record_app_decision AFTER UPDATE ON application_access_requests
    FOR EACH ROW WHEN (OLD.status='pending' AND (NEW.status<>'pending' OR NEW.id<>OLD.id)) EXECUTE FUNCTION record_approval();
CREATE TRIGGER record_org_decision AFTER UPDATE OF status ON tenant_app_requests
    FOR EACH ROW WHEN (OLD.status='pending' AND NEW.status<>'pending') EXECUTE FUNCTION record_approval();
CREATE TRIGGER record_registration_decision AFTER UPDATE OF status ON enrollments
    FOR EACH ROW WHEN (OLD.status='pending_approval' AND NEW.status<>'pending_approval') EXECUTE FUNCTION record_approval();

-- 数据初始化
INSERT INTO registration_policies (mode) VALUES ('invite_only');
