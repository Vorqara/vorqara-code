const API_BASE_URL = process.env.NEXT_PUBLIC_API_BASE_URL ?? "";

type ApiError = { message: string };

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    let body: ApiError = { message: `Request failed with status ${res.status}` };
    try {
      const parsed = (await res.json()) as ApiError;
      if (parsed && typeof parsed.message === "string") body = parsed;
    } catch {
      // keep default message
    }
    throw new Error(body.message);
  }
  return (await res.json()) as T;
}

export type ApiHealth = {
  status: string;
  service: string;
  database: "connected" | "unavailable";
};
