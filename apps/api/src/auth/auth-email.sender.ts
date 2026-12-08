import { Injectable, ServiceUnavailableException } from "@nestjs/common";

export const AUTH_EMAIL_SENDER = Symbol("AUTH_EMAIL_SENDER");

export interface AuthEmailSender {
  sendVerificationCode(input: {
    to: string;
    code: string;
    expiresInMinutes: number;
  }): Promise<void>;
}

/**
 * Deliberately fails closed until an approved transactional email provider is
 * configured. Verification codes are never written to application logs.
 */
@Injectable()
export class UnconfiguredAuthEmailSender implements AuthEmailSender {
  async sendVerificationCode(): Promise<void> {
    throw new ServiceUnavailableException(
      "Transactional email delivery has not been configured",
    );
  }
}
