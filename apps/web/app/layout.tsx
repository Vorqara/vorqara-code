import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Vorqara Code — Application Security Platform",
  description:
    "Application Security and DevSecOps platform by Vorqara Technologies: SAST, SCA, secrets detection, vulnerability management and release gates.",
  icons: {
    icon: [
      {
        url: "/icons/vorqara-code-app-icon-32.png",
        type: "image/png",
        sizes: "32x32",
      },
      {
        url: "/icons/vorqara-code-app-icon-64.png",
        type: "image/png",
        sizes: "64x64",
      },
    ],
    apple: {
      url: "/icons/vorqara-code-app-icon-64.png",
      type: "image/png",
      sizes: "64x64",
    },
  },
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
