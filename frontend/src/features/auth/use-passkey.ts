import { useEffect, useRef } from "react";
import { request, RequestError } from "@/api/client";
import type { Values } from "@/api/contracts";
import type { Actions } from "@/shared/actions";
import { useAction } from "@/shared/use-action";

export const passkeysPath = "/account/passkeys";
export const passkeysSupported =
  window.isSecureContext &&
  typeof PublicKeyCredential !== "undefined" &&
  typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function" &&
  typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function" &&
  typeof PublicKeyCredential.prototype.toJSON === "function";

export const registrationSteps = {
  prepare: "准备创建通行密钥",
  verify: "等待设备验证",
  save: "完成添加",
};
export type RegistrationStep = keyof typeof registrationSteps | "done";

export function usePasskey(mutate: Actions["mutate"]) {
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
        register ? passkeysPath : `${endpoint}/start`,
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
        register ? passkeysPath : `${endpoint}/finish`,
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
