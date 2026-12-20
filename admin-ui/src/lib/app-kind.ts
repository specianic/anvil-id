// What kind of app a client is (web app, single-page app, native app, machine-to-machine, agent),
// read back from the fields the "What are you building?" presets set (APP_TYPES in
// components/AppTypePicker.tsx). The console stores no app type: the kind is derived every time, so
// a client created through the admin API, a configuration file or dynamic registration gets one too.
//
// The mapping is the inverse of the presets:
//
//   preset   client_kind   grant_types                          client_type    application_type
//   agent    agent         authorization_code (+ refresh_token)  (any)          (any)
//   m2m      application   client_credentials, no authorization_code
//   native   application   authorization_code                    (any)          native
//   spa      application   authorization_code                    public         web
//   web      application   authorization_code                    confidential   web
//
// Combinations no preset produces fall back to the closest kind by grants: a client with
// client_credentials but no authorization code is machine-to-machine; everything else is decided by
// client and application type as above (a client with neither grant counts as a web app).
import type { components } from "@/api/schema";
import type { AppTypeId } from "@/components/AppTypePicker";

type ClientView = components["schemas"]["ClientView"];

export type AppKind = AppTypeId;

export const APP_KIND_LABELS: Record<AppKind, string> = {
  web: "Web app",
  spa: "Single-page app",
  native: "Native app",
  m2m: "Machine-to-machine",
  agent: "Agent",
};

type KindFields = Pick<ClientView, "client_kind" | "grant_types" | "client_type" | "application_type">;

export function appKind(client: KindFields): AppKind {
  const userSignIn = client.grant_types.includes("authorization_code");
  if (client.client_kind === "agent") return "agent";
  if (!userSignIn && client.grant_types.includes("client_credentials")) return "m2m";
  if (client.application_type === "native") return "native";
  if (client.client_type === "public") return "spa";
  return "web";
}
