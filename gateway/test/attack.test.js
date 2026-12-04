// Deliberately injected attacks against a running DataVault stack (real Hardhat
// node, deployed ConsentRegistry, Express gateway, revocation listener, mock IPFS).
//
// Threat model: the attacker is a requester whose consent the owner has revoked
// (a malicious insider), or someone who controls the storage layer.
//
//   Attack 1  Stolen-session replay      reuse the requester's bearer token after revocation
//   Attack 2  Cached-key attack          keep the file key and the CID, read the ciphertext
//                                        straight from IPFS, bypassing the gateway
//   Attack 3  Ciphertext tampering       a malicious storage node swaps the bytes behind a CID
//
// Attack 2 is expected to SUCCEED against plain revoke (that is the honest limit
// of any revocation scheme) and to FAIL once the owner uses revoke-and-rotate.
import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, execSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import { DataVaultClient, ACTIONS, decryptFile } from "@datavault/shared";
import { CID } from "multiformats/cid";
import { openDb } from "../src/db.js";
import { createStorage } from "../src/storage.js";
import { createRegistry } from "../src/registry.js";
import { createListener } from "../src/listener.js";
import { createApp } from "../src/app.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const contractsDir = path.resolve(here, "..", "..", "contracts");
const artifactPath = path.join(contractsDir, "artifacts", "contracts", "ConsentRegistry.sol", "ConsentRegistry.json");
const RPC_PORT = 8548;
const RPC = `http://127.0.0.1:${RPC_PORT}`;
const HH_KEYS = [
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80", // #0 deployer
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d", // #1 gateway
];

let node, server, listener, db, tmp, provider, gatewayUrl, deployment, storage;
let owner, attacker; // DataVaultClient instances
const enc = new TextEncoder();
const dec = new TextDecoder();
const SECRET = "Patient: A. Example\nHbA1c: 5.4%\nNotes: all normal";

async function waitForRpc() {
  for (let i = 0; i < 120; i++) {
    try {
      const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }) });
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error("Hardhat node did not start");
}

async function newUser(funder) {
  const w = ethers.Wallet.createRandom().connect(provider);
  await (await funder.sendTransaction({ to: w.address, value: ethers.parseEther("10") })).wait();
  const c = new DataVaultClient({ gatewayUrl, signer: new ethers.NonceManager(w), deployment });
  c.wallet = w;
  return c;
}

const waitFor = async (fn, ms = 5000) => {
  const t = Date.now();
  while (Date.now() - t < ms) {
    if (await fn()) return true;
    await new Promise((r) => setTimeout(r, 50));
  }
  return false;
};

before(async () => {
  if (!fs.existsSync(artifactPath)) execSync("npx hardhat compile", { cwd: contractsDir, stdio: "inherit" });
  node = spawn("npx", ["hardhat", "node", "--port", String(RPC_PORT)], { cwd: contractsDir, stdio: "ignore", shell: process.platform === "win32" });
  await waitForRpc();

  provider = new ethers.JsonRpcProvider(RPC, undefined, { pollingInterval: 100, cacheTimeout: -1 });
  const deployer = new ethers.NonceManager(new ethers.Wallet(HH_KEYS[0], provider));
  const gatewayWallet = new ethers.Wallet(HH_KEYS[1]);
  const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, deployer);
  const registryContract = await factory.deploy(await deployer.getAddress());
  const rcpt = await registryContract.deploymentTransaction().wait();
  await (await registryContract.setGateway(gatewayWallet.address, true)).wait();
  deployment = { network: "hardhat-test", chainId: 31337, address: await registryContract.getAddress(), deployBlock: rcpt.blockNumber, abi: artifact.abi };

  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "datavault-attack-"));
  db = openDb(path.join(tmp, "gw.db"));
  storage = createStorage({ mode: "mock", mockDir: path.join(tmp, "ipfs") });
  const registry = createRegistry({ provider, gatewayPrivateKey: HH_KEYS[1], deployment });
  listener = createListener({ registry, db, storage, pollMs: 100, sweepMs: 3_600_000, logger: {} });
  const config = {
    network: "hardhat-test", deployment, corsOrigin: "*", siweDomains: ["localhost:5173"],
    sessionHours: 1, logAccessOnChain: true, maxUploadMb: 5,
  };
  const app = createApp({ config, db, storage, registry, listener });
  await new Promise((r) => (server = app.listen(0, r)));
  gatewayUrl = `http://127.0.0.1:${server.address().port}`;
  listener.start();

  owner = await newUser(deployer);
  attacker = await newUser(deployer);
  for (const u of [owner, attacker]) {
    await u.signIn();
    await u.unlockEncryptionKey();
  }
});

after(async () => {
  listener?.stop();
  server?.close();
  db?.close();
  node?.kill();
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
});

test("Attack 1: replaying a stolen session token after revocation is denied", async () => {
  const { dataId } = await owner.uploadAndRegister(enc.encode(SECRET), "Health");
  const g = await owner.grant(dataId, attacker.address, "research", ACTIONS.READ, 0);
  assert.equal(dec.decode((await attacker.fetchData(dataId, "research")).plaintext), SECRET);

  const stolenToken = attacker.token; // the attacker (or a thief) saved the bearer token
  await owner.revoke(g.consentId);

  // Replay the saved token with a plain HTTP call, no client library involved.
  const t0 = Date.now();
  const res = await fetch(`${gatewayUrl}/data/${dataId}?purpose=research&action=read`, { headers: { Authorization: `Bearer ${stolenToken}` } });
  const ms = Date.now() - t0;
  assert.equal(res.status, 403, "a valid session must not be enough: consent is checked on every request");
  const body = await res.json();
  assert.equal(body.ciphertext, undefined, "no ciphertext may be released");
  console.log(`    [attack 1] stolen token after revoke -> HTTP ${res.status} in ${ms} ms, no data released`);
});

let cachedKey, oldCid, plainRevokeDataId;

test("Attack 2a: cached key + direct IPFS read SUCCEEDS after a plain revoke (limitation shown)", async () => {
  const { dataId } = await owner.uploadAndRegister(enc.encode(SECRET), "Health");
  plainRevokeDataId = dataId;
  const g = await owner.grant(dataId, attacker.address, "research", ACTIONS.READ, 0);
  const r = await attacker.fetchData(dataId, "research");
  cachedKey = r.fileKey; // the attacker keeps the symmetric key
  oldCid = r.cid; //       ... and the content address

  await owner.revoke(g.consentId);
  await assert.rejects(attacker.fetchData(dataId, "research"), (e) => e.status === 403); // gateway says no
  assert.ok(await waitFor(() => !db.getWrappedKey(dataId, attacker.address)), "listener deletes the wrapped key");

  // The attacker goes around the gateway: public IPFS content is readable by CID.
  const ciphertext = await storage.cat(oldCid);
  const stolen = dec.decode(await decryptFile(ciphertext, cachedKey));
  assert.equal(stolen, SECRET);
  console.log("    [attack 2a] plain revoke: attacker still decrypts the OLD ciphertext straight from IPFS (data already seen)");
});

test("Attack 2b: after revoke-and-rotate the cached key opens nothing new, and the old CID is unpinned", async () => {
  const dataId = (await owner.uploadAndRegister(enc.encode(SECRET), "Health")).dataId;
  const g = await owner.grant(dataId, attacker.address, "research", ACTIONS.READ, 0);
  const r = await attacker.fetchData(dataId, "research");
  const key = r.fileKey;
  const before = r.cid;

  const t0 = Date.now();
  const { rotated } = await owner.revokeAndRotate(g.consentId);
  const rotateMs = Date.now() - t0;
  assert.notEqual(rotated.cid, before);

  const newCipher = await storage.cat(rotated.cid);
  await assert.rejects(decryptFile(newCipher, key), /Decryption failed/);
  assert.ok(await waitFor(async () => !(await storage.cat(before).then(() => true, () => false))), "old CID unpinned");
  await assert.rejects(attacker.fetchData(dataId, "research"), (e) => e.status === 403);
  console.log(`    [attack 2b] revoke-and-rotate (${rotateMs} ms): cached key fails on the new ciphertext; old CID unpinned`);
});

test("Attack 3: a malicious storage node swapping the ciphertext is caught by the on-chain hash", async () => {
  const dataId = (await owner.uploadAndRegister(enc.encode(SECRET), "Health")).dataId;
  await owner.grant(dataId, attacker.address, "research", ACTIONS.READ, 0);
  assert.equal(dec.decode((await attacker.fetchData(dataId, "research")).plaintext), SECRET);

  // The storage node replaces the bytes behind the CID with attacker-chosen bytes of the same shape.
  const { cid } = await owner.getData(dataId);
  const file = path.join(tmp, "ipfs", CID.parse(cid).toString());
  const bytes = fs.readFileSync(file);
  bytes[bytes.length - 20] ^= 0xff; // flip one bit-pattern inside the ciphertext body
  fs.writeFileSync(file, bytes);

  const res = await fetch(`${gatewayUrl}/data/${dataId}?purpose=research&action=read`, { headers: { Authorization: `Bearer ${attacker.token}` } });
  assert.equal(res.status, 502);
  const body = await res.json();
  assert.match(body.error, /Integrity check failed/);
  assert.equal(body.ciphertext, undefined);
  console.log(`    [attack 3] tampered ciphertext -> HTTP ${res.status} "${body.error}"`);
});
