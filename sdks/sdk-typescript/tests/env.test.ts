import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { HttpClient } from "../src/http.js";

describe("environment names", () => {
  const originalEnv = process.env;

  beforeEach(() => {
    process.env = { ...originalEnv };
    for (const name of ["TOKEN", "ADDR"]) {
      delete process.env[`GATEHOUSE_${name}`];
      delete process.env[`AGENT_VAULT_${name}`];
    }
  });

  afterEach(() => {
    process.env = originalEnv;
    vi.restoreAllMocks();
  });

  it("honours the new names alone", () => {
    process.env.GATEHOUSE_TOKEN = "t";
    process.env.GATEHOUSE_ADDR = "http://new:1";
    expect(HttpClient.fromConfig().getBaseUrl()).toBe("http://new:1");
  });

  it("honours the old names alone and logs once", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.resetModules();
    const { HttpClient: Fresh } = await import("../src/http.js");
    process.env.AGENT_VAULT_TOKEN = "t";
    process.env.AGENT_VAULT_ADDR = "http://old:2";
    expect(Fresh.fromConfig().getBaseUrl()).toBe("http://old:2");
    expect(Fresh.fromConfig().getBaseUrl()).toBe("http://old:2");
    expect(warn).toHaveBeenCalledTimes(2);
  });

  it("lets the new name win when both are set", () => {
    process.env.GATEHOUSE_TOKEN = "t";
    process.env.GATEHOUSE_ADDR = "http://new:1";
    process.env.AGENT_VAULT_ADDR = "http://old:2";
    expect(HttpClient.fromConfig().getBaseUrl()).toBe("http://new:1");
  });

  it("accepts an old-only token", () => {
    process.env.AGENT_VAULT_TOKEN = "t";
    expect(() => HttpClient.fromConfig()).not.toThrow();
  });
});
