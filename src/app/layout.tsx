import type { Metadata } from "next";
import "./globals.css";
import QueryProvider from "@/lib/QueryProvider";
import ClientLayout from "@/components/ClientLayout";
import AuthProvider from "@/components/AuthProvider";

export const metadata: Metadata = {
  title: "ThreatLens | Security Operations Platform",
  description: "Enterprise-grade production SOC workflow platform",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <head>
        {/* Google Fonts for Modern UI and Technical Data Systems */}
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet" />
        
        {/* Material Symbols Outlined for Clean Technical Icons */}
        <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:opsz,wght,FILL,GRAD@20..48,100..700,0..1,-50..200" />
      </head>
      <body>
        <QueryProvider>
          <AuthProvider>
            <ClientLayout>{children}</ClientLayout>
          </AuthProvider>
        </QueryProvider>
      </body>
    </html>
  );
}
