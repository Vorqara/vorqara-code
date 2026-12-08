import { Injectable, ServiceUnavailableException } from "@nestjs/common";
import type { AuthEmailSender } from "./auth-email.sender";

const RESEND_ENDPOINT = "https://api.resend.com/emails";
const REQUEST_TIMEOUT_MS = 8_000;

/**
 * Resend implementation for passwordless authentication messages.
 *
 * Credentials and sender identity are read only at request time from the
 * server-side environment. Provider response bodies are deliberately not
 * propagated to clients or logs.
 */
@Injectable()
export class ResendAuthEmailSender implements AuthEmailSender {
  async sendVerificationCode(input: {
    to: string;
    code: string;
    expiresInMinutes: number;
  }): Promise<void> {
    const apiKey = process.env.RESEND_API_KEY;
    const from = process.env.RESEND_FROM_EMAIL;

    if (!apiKey || !from) {
      throw new ServiceUnavailableException(
        "Transactional email delivery is not configured",
      );
    }

    const subject = "Your Vorqara Code sign-in code";
    const text = [
      "Your Vorqara Code verification code is:",
      "",
      input.code,
      "",
      `This code expires in ${input.expiresInMinutes} minutes and can only be used once.`,
      "If you did not request this code, you can ignore this email.",
      "",
      "Vorqara Technologies",
      "Security and infrastructure, connected.",
    ].join("\n");
    const html = `<!doctype html>
<html lang="en">
  <body style="margin:0;padding:32px 16px;background:#f4f6fa;font-family:Arial,Helvetica,sans-serif;color:#111827">
    <main style="max-width:480px;margin:0 auto;padding:32px;background:#ffffff;border:1px solid #e5e7eb;border-radius:16px">
      <p style="margin:0 0 24px;font-size:13px;font-weight:700;letter-spacing:.12em;color:#64748b">VORQARA CODE</p>
      <h1 style="margin:0 0 12px;font-size:24px">Your sign-in code</h1>
      <p style="margin:0 0 24px;color:#475569;line-height:1.6">Use this one-time verification code to continue signing in.</p>
      <p style="margin:0 0 24px;padding:18px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;text-align:center;font-size:32px;font-weight:700;letter-spacing:.28em;font-variant-numeric:tabular-nums">${input.code}</p>
      <p style="margin:0 0 12px;color:#475569;line-height:1.6">This code expires in ${input.expiresInMinutes} minutes and can only be used once.</p>
      <p style="margin:0;color:#64748b;font-size:13px;line-height:1.6">If you did not request this code, you can safely ignore this email.</p>
      <hr style="margin:28px 0 18px;border:0;border-top:1px solid #e5e7eb" />
      <p style="margin:0;color:#64748b;font-size:12px">Vorqara Technologies · Security and infrastructure, connected.</p>
    </main>
  </body>
</html>`;

    let response: Response;
    try {
      response = await fetch(RESEND_ENDPOINT, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from,
          to: [input.to],
          subject,
          text,
          html,
        }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      throw new ServiceUnavailableException(
        "Verification email could not be delivered. Please try again.",
      );
    }

    if (!response.ok) {
      // Do not expose provider response bodies, which may contain recipient
      // details or operational metadata.
      throw new ServiceUnavailableException(
        "Verification email could not be delivered. Please try again.",
      );
    }
  }
}
