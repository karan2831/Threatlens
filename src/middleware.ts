import { auth } from "@/auth";
import { NextResponse } from "next/server";

// Routes that are always public — never redirect these
const PUBLIC_PATHS = ["/login", "/unauthorized"];

// Routes that require authentication
const PROTECTED_PREFIXES = [
  "/dashboard",
  "/alerts",
  "/incidents",
  "/investigations",
  "/threat-intelligence",
  "/assets",
  "/reports",
  "/connectors",
  "/operations",
  "/simulations",
  "/settings",
];

export default auth((req) => {
  const { nextUrl } = req;
  const { pathname } = nextUrl;
  const isLoggedIn = !!req.auth;

  // --- Diagnostic logging ---
  console.log(
    `[Middleware] pathname=${pathname} | authenticated=${isLoggedIn}`
  );

  // 1. Always allow Auth.js internal API routes (belt-and-suspenders guard)
  if (pathname.startsWith("/api/auth")) {
    return NextResponse.next();
  }

  // 2. Public paths — allow unconditionally
  if (PUBLIC_PATHS.some((p) => pathname === p || pathname.startsWith(p + "/"))) {
    // Authenticated users visiting /login → redirect once to /dashboard
    if (isLoggedIn && pathname === "/login") {
      console.log(`[Middleware] Authenticated user on /login → redirecting to /dashboard`);
      return NextResponse.redirect(new URL("/dashboard", nextUrl));
    }
    return NextResponse.next();
  }

  // 3. Determine if route requires auth
  const isProtected = PROTECTED_PREFIXES.some((prefix) =>
    pathname.startsWith(prefix)
  );

  if (isProtected && !isLoggedIn) {
    console.log(
      `[Middleware] Unauthenticated access to ${pathname} → redirecting to /login`
    );
    return NextResponse.redirect(new URL("/login", nextUrl));
  }

  // 4. Admin-only guard for /settings — only runs when authenticated
  if (pathname.startsWith("/settings") && isLoggedIn) {
    const role = (req.auth?.user as any)?.role;
    if (role !== "Admin") {
      console.log(
        `[Middleware] Non-admin role "${role}" blocked from /settings → /unauthorized`
      );
      return NextResponse.redirect(new URL("/unauthorized", nextUrl));
    }
  }

  return NextResponse.next();
});

export const config = {
  matcher: [
    /*
     * Match all paths EXCEPT:
     *  - /api/auth/* (Auth.js internals)
     *  - /_next/static, /_next/image (Next.js assets)
     *  - /favicon.ico
     */
    "/((?!api/auth|_next/static|_next/image|favicon.ico).*)",
  ],
};
