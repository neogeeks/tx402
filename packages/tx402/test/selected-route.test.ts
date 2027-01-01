import { encodePaymentRequiredHeader } from "@x402/core/http";
import { afterEach, expect, it, vi } from "vitest";
import { createTx402Client, type Tx402ClientConfig } from "../src/core/client.js";
import { MemorySpendStore } from "../src/core/ledger.js";

const url = "https://merchant.example/report";
const offer = {
  scheme: "exact",
  network: "eip155:8453" as const,
  amount: "5000",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  payTo: "0x2222222222222222222222222222222222222222",
  maxTimeoutSeconds: 60,
  extra: { name: "USD Coin", version: "2" },
};

function fixture(config: Tx402ClientConfig) {
  const calls: string[] = [];
  const store = new MemorySpendStore();
  const reserve = vi.spyOn(store, "reserve");
  const release = vi.spyOn(store, "release");
  const expose = vi.spyOn(store, "expose");
  const sign = vi.fn((): Promise<never> => Promise.reject(new Error("fake signer")));
  vi.stubGlobal("fetch", async (input: Request | string | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    if (request.url === url) {
      calls.push(request.headers.has("payment-signature") ? "retry" : "initial");
      return new Response(null, {
        status: 402,
        headers: {
          "payment-required": encodePaymentRequiredHeader({
            x402Version: 2,
            resource: { url },
            accepts: [offer],
          }),
        },
      });
    }
    const rpc = (await request.json()) as { id: number; method: string };
    if (!["eth_chainId", "eth_call"].includes(rpc.method)) throw Error("unexpected RPC");
    return Response.json({
      jsonrpc: "2.0",
      id: rpc.id,
      result: rpc.method === "eth_chainId" ? "0x2105" : "0x" + "f".repeat(64),
    });
  });
  const client = createTx402Client({
    policy: {
      allowedNetworks: ["eip155:8453"],
      maxPerRequest: "0.10 USDC",
      maxPerHour: "1.00 USDC",
    },
    signers: {
      evm: {
        kind: "evm",
        getAddress: () =>
          Promise.resolve("0x1111111111111111111111111111111111111111" as const),
        signTypedData: sign,
      },
    },
    spendStore: store,
    ...config,
  });
  return { client, calls, reserve, release, expose, sign };
}
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

for (const action of ["fetch", "plan"] as const) {
  for (const mode of ["deny", "throw", "malformed", "async"] as const) {
    it(action + " rejects " + mode + " before reserving or signing", async () => {
      const gate = vi.fn(() => {
        if (mode === "throw") throw Error("sensitive failure");
        if (mode === "malformed") return "yes" as unknown as boolean;
        if (mode === "async") return Promise.resolve(true) as unknown as boolean;
        return false;
      });
      const x = fixture({ allowSelectedRoute: gate });
      await expect(x.client[action](url, { method: "POST" })).rejects.toMatchObject({
        code: "TX402_POLICY_DOMAIN",
        retryable: false,
        message: "Selected destination denied by buyer policy",
      });
      expect(gate).toHaveBeenCalledWith(
        expect.objectContaining({
          url,
          method: "POST",
          resource: url,
          amountAtomic: "5000",
          payTo: offer.payTo,
        }),
      );
      expect(x.reserve).not.toHaveBeenCalled();
      expect(x.release).not.toHaveBeenCalled();
      expect(x.expose).not.toHaveBeenCalled();
      expect(x.sign).not.toHaveBeenCalled();
      expect(x.calls).toEqual(["initial"]);
    });
  }
}
it("rejects invalid policy configuration synchronously", () => {
  expect(() =>
    createTx402Client({ allowSelectedRoute: 1 as unknown as () => boolean }),
  ).toThrow(/allowSelectedRoute/);
});
it("re-evaluates after a dry run", async () => {
  const gate = vi.fn().mockReturnValueOnce(true).mockReturnValueOnce(false);
  const x = fixture({ allowSelectedRoute: gate });
  await x.client.plan(url);
  await expect(x.client.fetch(url)).rejects.toMatchObject({ code: "TX402_POLICY_DOMAIN" });
  expect(gate).toHaveBeenCalledTimes(2);
  expect(x.reserve).not.toHaveBeenCalled();
  expect(x.sign).not.toHaveBeenCalled();
});
for (const config of [{}, { allowSelectedRoute: () => true }]) {
  it("preserves the reservation lifecycle when the fake signer rejects", async () => {
    const x = fixture(config);
    await expect(x.client.fetch(url)).rejects.toBeDefined();
    expect(x.sign).toHaveBeenCalledOnce();
    expect(x.reserve).toHaveBeenCalledOnce();
    expect(x.release).toHaveBeenCalledOnce();
    expect(x.expose).not.toHaveBeenCalled();
    expect(x.client.getBudgetState().reservedAtomic).toBe("0");
    expect(x.calls).toEqual(["initial"]);
  });
}
