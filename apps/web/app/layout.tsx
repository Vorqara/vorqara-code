import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Vorqara Code — Application Security Platform",
  description:
    "Application Security and DevSecOps platform by Vorqara Technologies: SAST, SCA, secrets detection, vulnerability management and release gates.",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
