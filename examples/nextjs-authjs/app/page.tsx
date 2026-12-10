import { auth, signIn, signOut } from "@/auth";

export const dynamic = "force-dynamic";

export default async function Home() {
  const session = await auth();

  if (!session?.user) {
    return (
      <main>
        <h1>AnvilID + Next.js + Auth.js</h1>
        <p>You are not signed in.</p>
        <form
          action={async () => {
            "use server";
            await signIn("anvilid", { redirectTo: "/" });
          }}
        >
          <button type="submit">Sign in with AnvilID</button>
        </form>
      </main>
    );
  }

  return (
    <main>
      <h1>AnvilID + Next.js + Auth.js</h1>
      <p>Signed in as {session.user.email ?? session.user.name}</p>
      <form
        action={async () => {
          "use server";
          await signOut({ redirectTo: "/" });
        }}
      >
        <button type="submit">Sign out</button>
      </form>
    </main>
  );
}
