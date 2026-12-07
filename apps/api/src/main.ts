import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import { json } from "express";
import type { Request, Response } from "express";
import { AppModule } from "./app.module";

function allowedOrigins(): string[] {
  const configured = process.env.API_ALLOWED_ORIGINS;
  if (configured) {
    return configured
      .split(",")
      .map((origin) => origin.trim())
      .filter(Boolean);
  }

  if (process.env.NODE_ENV === "production") {
    throw new Error(
      "API_ALLOWED_ORIGINS must be explicitly configured in production",
    );
  }

  return ["http://localhost:3000"];
}

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create(AppModule, {
    // Keep request bodies deliberately small; repository archives are handled
    // by the isolated scanner pipeline, not uploaded to the API process.
    bodyParser: false,
  });

  // Scanner results are bounded and normalized, but larger than the default 100kb JSON limit.
  app.use(json({
    limit: "8mb",
    verify: (request: Request & { rawBody?: Buffer }, _response: Response, body: Buffer) => {
      request.rawBody = Buffer.from(body);
    },
  }));

  app.enableCors({
    origin: allowedOrigins(),
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "X-Request-Id"],
    maxAge: 600,
  });

  app.enableShutdownHooks();

  const port = Number(process.env.API_PORT ?? 4000);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("API_PORT must be a valid TCP port");
  }

  await app.listen(port, process.env.API_HOST ?? "0.0.0.0");
}

bootstrap().catch((err: unknown) => {
  // eslint-disable-next-line no-console
  console.error("Failed to start API", err);
  process.exit(1);
});
