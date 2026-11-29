const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_123";
const BOB_UID = "bob_456";
const DATABASE_ID = "ai-studio-android-873d9181-5935-488c-9408-a6604560b0cb";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

function getDb(context) {
  return context.firestore();
}

test("Unauthenticated user cannot read, list, write, or delete security vault", async () => {
  const unauthDb = getDb(testEnv.unauthenticatedContext());
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("security_vault").get());
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("security_vault").doc("default").get());
  await assertFails(
    unauthDb.collection("users").doc(ALICE_UID).collection("security_vault").doc("default").set({
      userId: ALICE_UID,
      preferredDns: "1.1.1.1",
      antiDpiEnabled: true,
      blockedDomains: ["bad.example"],
      createdAt: new Date(Date.now() - 1000),
      updatedAt: new Date(Date.now() - 1000),
    })
  );
});

test("Authenticated owner: valid create, list, get, partial update, and delete succeed", async () => {
  const aliceDb = getDb(testEnv.authenticatedContext(ALICE_UID));
  const created = new Date(Date.now() - 10000);
  const vaultRef = aliceDb.collection("users").doc(ALICE_UID).collection("security_vault").doc("default");

  await assertSucceeds(
    vaultRef.set({
      userId: ALICE_UID,
      preferredDns: "1.1.1.1",
      antiDpiEnabled: true,
      blockedDomains: ["phish.example", "tracker.example"],
      createdAt: created,
      updatedAt: created,
    })
  );

  await assertSucceeds(vaultRef.get());
  await assertSucceeds(aliceDb.collection("users").doc(ALICE_UID).collection("security_vault").get());

  await assertSucceeds(
    vaultRef.update({
      preferredDns: "9.9.9.9",
      antiDpiEnabled: false,
      blockedDomains: ["phish.example"],
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  await assertSucceeds(vaultRef.delete());
});

test("Cross-user isolation prevents Bob from accessing or modifying Alice's vault", async () => {
  await testEnv.withSecurityRulesDisabled(async (context) => {
    const db = getDb(context);
    const created = new Date(Date.now() - 10000);
    await db.collection("users").doc(ALICE_UID).collection("security_vault").doc("default").set({
      userId: ALICE_UID,
      preferredDns: "1.1.1.1",
      antiDpiEnabled: true,
      blockedDomains: [],
      createdAt: created,
      updatedAt: created,
    });
  });

  const bobDb = getDb(testEnv.authenticatedContext(BOB_UID));
  const aliceVaultRef = bobDb.collection("users").doc(ALICE_UID).collection("security_vault").doc("default");

  await assertFails(aliceVaultRef.get());
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("security_vault").get());
  await assertFails(
    aliceVaultRef.update({
      preferredDns: "8.8.8.8",
      updatedAt: new Date(Date.now() - 1000),
    })
  );
  await assertFails(aliceVaultRef.delete());
});

test("Shadow updates, @DocumentId 'id' leakage, immutable field tampering, and oversized/future inputs fail", async () => {
  const aliceDb = getDb(testEnv.authenticatedContext(ALICE_UID));
  const created = new Date(Date.now() - 10000);
  const collectionRef = aliceDb.collection("users").doc(ALICE_UID).collection("security_vault");

  // Extra 'id' or ghost field must fail create
  await assertFails(
    collectionRef.doc("with_id").set({
      id: "with_id",
      userId: ALICE_UID,
      preferredDns: "1.1.1.1",
      antiDpiEnabled: true,
      blockedDomains: [],
      createdAt: created,
      updatedAt: created,
    })
  );

  // Future timestamp must fail
  await assertFails(
    collectionRef.doc("future_ts").set({
      userId: ALICE_UID,
      preferredDns: "1.1.1.1",
      antiDpiEnabled: true,
      blockedDomains: [],
      createdAt: new Date(Date.now() + 60000),
      updatedAt: new Date(Date.now() + 60000),
    })
  );

  // Oversized blockedDomains (> 100) must fail
  const oversized = Array.from({ length: 101 }, (_, i) => `d${i}.example`);
  await assertFails(
    collectionRef.doc("too_many").set({
      userId: ALICE_UID,
      preferredDns: "1.1.1.1",
      antiDpiEnabled: true,
      blockedDomains: oversized,
      createdAt: created,
      updatedAt: created,
    })
  );

  // Valid create, then test immutable createdAt tampering & ghost field update
  await assertSucceeds(
    collectionRef.doc("default").set({
      userId: ALICE_UID,
      preferredDns: "1.1.1.1",
      antiDpiEnabled: true,
      blockedDomains: [],
      createdAt: created,
      updatedAt: created,
    })
  );

  await assertFails(
    collectionRef.doc("default").update({
      createdAt: new Date(Date.now() - 500),
      updatedAt: new Date(Date.now() - 500),
    })
  );

  await assertFails(
    collectionRef.doc("default").update({
      isAdmin: true,
      updatedAt: new Date(Date.now() - 500),
    })
  );
});
