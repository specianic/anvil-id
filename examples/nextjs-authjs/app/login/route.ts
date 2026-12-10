// GET /login starts the sign-in with AnvilID (Auth.js's own sign-in endpoint needs a POST
// with a CSRF token). signIn() throws Next.js's redirect to AnvilID's authorization endpoint.
import { signIn } from "@/auth";

export async function GET() {
  await signIn("anvilid", { redirectTo: "/" });
}
