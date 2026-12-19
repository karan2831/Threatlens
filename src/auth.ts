import NextAuth, { CredentialsSignin } from "next-auth";
import CredentialsProvider from "next-auth/providers/credentials";
import { getApiBaseUrl } from "@/lib/api-config";

if (!process.env.AUTH_SECRET) {
  console.warn("Missing AUTH_SECRET in .env.local");
}

class BackendUnavailableError extends CredentialsSignin {
  code = "backend_unavailable";
}

class AccountDisabledError extends CredentialsSignin {
  code = "account_disabled";
}

export const { handlers, auth, signIn, signOut } = NextAuth({
  trustHost: true,
  providers: [
    CredentialsProvider({
      name: "credentials",
      credentials: {
        username: { label: "Username", type: "text" },
        password: { label: "Password", type: "password" }
      },
      async authorize(credentials) {
        if (!credentials?.username || !credentials?.password) return null;

        let res: Response;
        try {
          res = await fetch(`${getApiBaseUrl()}/auth/login-json`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              username: credentials.username,
              password: credentials.password
            })
          });
        } catch (e) {
          console.error("Auth.js authorization error connecting to FastAPI:", e);
          throw new BackendUnavailableError();
        }

        if (res.status === 403) {
          throw new AccountDisabledError();
        }
        if (res.status >= 500) {
          throw new BackendUnavailableError();
        }
        if (!res.ok) return null;

        const data = await res.json();
        if (data && data.access_token) {
          return {
            id: data.username,
            name: data.username,
            email: `${data.username}@threatlens.local`,
            role: data.role,
            accessToken: data.access_token,
            username: data.username
          };
        }
        return null;
      }
    })
  ],

  callbacks: {
    async jwt({ token, user }) {
      if (user) {
        token.accessToken = (user as any).accessToken;
        token.role = (user as any).role;
        token.username = (user as any).username;
      }
      return token;
    },

    async session({ session, token }) {
      (session as any).accessToken = token.accessToken;
      if (session.user) {
        (session.user as any).role = token.role;
        (session.user as any).username = token.username;
      }
      return session;
    }
  },

  pages: {
    signIn: "/login"
  },

  secret: process.env.AUTH_SECRET
});
