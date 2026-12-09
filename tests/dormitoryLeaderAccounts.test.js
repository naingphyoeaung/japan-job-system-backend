import test from "node:test";
import assert from "node:assert/strict";
import express from "express";
import request from "supertest";
import bcrypt from "bcryptjs";
import { createDormitoryLeaderAccountsRouter } from "../src/routes/dormitoryLeaderAccounts.js";

function createHarness(options = {}) {
  const accounts = new Map();
  const users = new Map();
  const calls = [];
  const failures = {};

  const firestore = {
    collection(name) {
      assert.equal(name, "dormitoryLeaderAccounts");

      return {
        doc(id) {
          return {
            async get() {
              const data = accounts.get(id);
              return {
                exists: Boolean(data),
                data: () => data ? { ...data } : undefined,
                id,
              };
            },
            async create(data) {
              if (accounts.has(id)) {
                const error = new Error("Already exists");
                error.code = 6;
                throw error;
              }
              accounts.set(id, { ...data });
            },
            async update(data) {
              if (failures.firestoreUpdate) {
                throw new Error("Mock Firestore update failure");
              }
              if (!accounts.has(id)) {
                throw new Error("Document not found");
              }
              accounts.set(id, { ...accounts.get(id), ...data });
            },
            async delete() {
              accounts.delete(id);
            },
          };
        },
        async get() {
          return {
            docs: [...accounts.entries()].map(([id, data]) => ({
              id,
              data: () => ({ ...data }),
            })),
          };
        },
      };
    },
  };

  const auth = {
    async getUser(uid) {
      calls.push(["getUser", uid]);
      if (failures.getUser) throw failures.getUser;
      const user = users.get(uid);
      if (!user) {
        const error = new Error("User not found");
        error.code = "auth/user-not-found";
        throw error;
      }
      return { ...user, customClaims: { ...(user.customClaims || {}) } };
    },
    async createUser(data) {
      calls.push(["createUser", data.uid]);
      if (failures.createUser) throw failures.createUser;
      if (users.has(data.uid)) {
        const error = new Error("Already exists");
        error.code = "auth/uid-already-exists";
        throw error;
      }
      users.set(data.uid, { ...data, customClaims: {} });
      return data;
    },
    async setCustomUserClaims(uid, claims) {
      calls.push(["setCustomUserClaims", uid]);
      if (failures.setCustomUserClaims) throw failures.setCustomUserClaims;
      const user = users.get(uid);
      if (!user) throw new Error("User not found");
      user.customClaims = { ...claims };
    },
    async createCustomToken(uid, claims) {
      calls.push(["createCustomToken", uid]);
      return `mock-token-${uid}-${claims.role}`;
    },
    async updateUser(uid, data) {
      calls.push(["updateUser", uid, data]);
      if (failures.updateUser) throw failures.updateUser;
      const user = users.get(uid);
      if (!user) {
        const error = new Error("User not found");
        error.code = "auth/user-not-found";
        throw error;
      }
      Object.assign(user, data);
      return user;
    },
    async revokeRefreshTokens(uid) {
      calls.push(["revokeRefreshTokens", uid]);
      if (failures.revokeRefreshTokens) throw failures.revokeRefreshTokens;
    },
    async deleteUser(uid) {
      calls.push(["deleteUser", uid]);
      if (failures.deleteUser) throw failures.deleteUser;
      users.delete(uid);
    },
  };

  const verifyFirebaseToken = (req, res, next) => {
    const role = req.headers["x-test-role"] || "admin";
    req.authUser = {
      uid: req.headers["x-test-uid"] || "admin-uid",
      role,
      leaderUsername: req.headers["x-test-username"] || "leader41",
      dormitoryNumber: "41",
    };
    next();
  };

  const verifyAppCheckToken = (req, res, next) => next();

  const requireAdmin = (req, res, next) => {
    if (req.authUser?.role !== "admin") {
      return res.status(403).json({
        success: false,
        message: "Admin permission is required.",
      });
    }
    next();
  };

  const app = express();
  app.use(express.json());
  app.use(
    "/api/dormitory-leader-accounts",
    createDormitoryLeaderAccountsRouter({
      firestore,
      auth,
      FieldValue: {
        serverTimestamp: () => "MOCK_TIMESTAMP",
      },
      verifyFirebaseToken,
      verifyAppCheckToken,
      requireAdmin,
    })
  );

  return { app, accounts, users, calls, failures };
}

async function seedAccount(harness, overrides = {}) {
  const password = overrides.password || "TestPassword123";
  const passwordHash = await bcrypt.hash(password, 4);

  const account = {
    uid: "leader-uid-41",
    username: "leader41",
    passwordHash,
    dormitoryNumber: "41",
    active: true,
    ...overrides,
  };

  harness.accounts.set("leader41", account);

  harness.users.set(account.uid, {
    uid: account.uid,
    disabled: false,
    customClaims: {
      role: "dormitoryLeader",
      dormitoryNumber: account.dormitoryNumber,
      leaderUsername: account.username,
    },
  });

  return account;
}

test("Admin can list accounts without exposing password hashes", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .get("/api/dormitory-leader-accounts");

  assert.equal(response.status, 200);
  assert.equal(response.body.success, true);
  assert.equal(response.body.data.length, 1);
  assert.equal(response.body.data[0].username, "leader41");
  assert.equal("passwordHash" in response.body.data[0], false);
});

test("Teacher and Leader cannot access Admin account list", async () => {
  const h = createHarness();

  for (const role of ["teacher", "dormitoryLeader"]) {
    const response = await request(h.app)
      .get("/api/dormitory-leader-accounts")
      .set("x-test-role", role);

    assert.equal(response.status, 403);
  }
});

test("Admin can create an account with a hashed password", async () => {
  const h = createHarness();

  const response = await request(h.app)
    .post("/api/dormitory-leader-accounts")
    .send({
      username: " NewLeader ",
      password: "StrongPassword123",
      dormitoryNumber: "47",
    });

  assert.equal(response.status, 201);
  assert.equal(response.body.data.username, "newleader");
  assert.equal(response.body.data.dormitoryNumber, "47");

  const saved = h.accounts.get("newleader");
  assert.ok(saved);
  assert.notEqual(saved.passwordHash, "StrongPassword123");
  assert.equal(
    await bcrypt.compare("StrongPassword123", saved.passwordHash),
    true
  );

  const user = h.users.get(saved.uid);
  assert.equal(user.customClaims.role, "dormitoryLeader");
  assert.equal(user.customClaims.dormitoryNumber, "47");
});

test("Account creation rejects invalid password and dormitory", async () => {
  const h = createHarness();

  const shortPassword = await request(h.app)
    .post("/api/dormitory-leader-accounts")
    .send({
      username: "leader42",
      password: "short",
      dormitoryNumber: "41",
    });

  assert.equal(shortPassword.status, 400);

  const invalidDorm = await request(h.app)
    .post("/api/dormitory-leader-accounts")
    .send({
      username: "leader42",
      password: "StrongPassword123",
      dormitoryNumber: "999",
    });

  assert.equal(invalidDorm.status, 400);
  assert.equal(h.accounts.size, 0);
});

test("Account creation rolls back Firestore if Firebase user creation fails", async () => {
  const h = createHarness();
  h.failures.createUser = new Error("Mock Auth failure");

  const response = await request(h.app)
    .post("/api/dormitory-leader-accounts")
    .send({
      username: "leader43",
      password: "StrongPassword123",
      dormitoryNumber: "51",
    });

  assert.equal(response.status, 500);
  assert.equal(h.accounts.has("leader43"), false);
});

test("Leader login succeeds with correct credentials", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .post("/api/dormitory-leader-accounts/login")
    .send({
      username: " LEADER41 ",
      password: "TestPassword123",
    });

  assert.equal(response.status, 200);
  assert.equal(response.body.success, true);
  assert.equal(response.body.data.dormitoryNumber, "41");
  assert.match(response.body.customToken, /^mock-token-/);
});

test("Leader login rejects wrong password and inactive account", async () => {
  const h = createHarness();
  await seedAccount(h);

  const wrongPassword = await request(h.app)
    .post("/api/dormitory-leader-accounts/login")
    .send({
      username: "leader41",
      password: "WrongPassword123",
    });

  assert.equal(wrongPassword.status, 401);

  h.accounts.get("leader41").active = false;

  const inactive = await request(h.app)
    .post("/api/dormitory-leader-accounts/login")
    .send({
      username: "leader41",
      password: "TestPassword123",
    });

  assert.equal(inactive.status, 401);
});

test("Admin assignment updates Firestore and Firebase claims", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .put("/api/dormitory-leader-accounts/leader41")
    .send({ dormitoryNumber: "47" });

  assert.equal(response.status, 200);
  assert.equal(h.accounts.get("leader41").dormitoryNumber, "47");
  assert.equal(
    h.users.get("leader-uid-41").customClaims.dormitoryNumber,
    "47"
  );
  assert.ok(
    h.calls.some((call) => call[0] === "revokeRefreshTokens")
  );
});

test("Admin reset password hashes new password and revokes sessions", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .post("/api/dormitory-leader-accounts/leader41/reset-password")
    .send({ newPassword: "NewStrongPassword123" });

  assert.equal(response.status, 200);
  assert.equal(
    await bcrypt.compare(
      "NewStrongPassword123",
      h.accounts.get("leader41").passwordHash
    ),
    true
  );
  assert.ok(
    h.calls.some((call) => call[0] === "revokeRefreshTokens")
  );
});

test("Admin can deactivate account and revoke sessions", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .patch("/api/dormitory-leader-accounts/leader41/status")
    .send({ active: false });

  assert.equal(response.status, 200);
  assert.equal(h.accounts.get("leader41").active, false);
  assert.equal(h.users.get("leader-uid-41").disabled, true);
  assert.ok(
    h.calls.some((call) => call[0] === "revokeRefreshTokens")
  );
});

test("Admin delete removes account and Auth user", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .delete("/api/dormitory-leader-accounts/leader41");

  assert.equal(response.status, 200);
  assert.equal(h.accounts.has("leader41"), false);
  assert.equal(h.users.has("leader-uid-41"), false);
});

test("Leader can change own password after verifying current password", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .put("/api/dormitory-leader-accounts/me/password")
    .set("x-test-role", "dormitoryLeader")
    .set("x-test-uid", "leader-uid-41")
    .set("x-test-username", "leader41")
    .send({
      currentPassword: "TestPassword123",
      newPassword: "AnotherStrongPassword123",
    });

  assert.equal(response.status, 200);
  assert.equal(
    await bcrypt.compare(
      "AnotherStrongPassword123",
      h.accounts.get("leader41").passwordHash
    ),
    true
  );
});

test("Leader cannot change another account through Admin endpoints", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .post("/api/dormitory-leader-accounts/leader41/reset-password")
    .set("x-test-role", "dormitoryLeader")
    .send({ newPassword: "AnotherStrongPassword123" });

  assert.equal(response.status, 403);
});

test("Leader cannot change password with an incorrect current password", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .put("/api/dormitory-leader-accounts/me/password")
    .set("x-test-role", "dormitoryLeader")
    .set("x-test-uid", "leader-uid-41")
    .send({
      currentPassword: "IncorrectPassword123",
      newPassword: "AnotherStrongPassword123",
    });

  assert.equal(response.status, 401);
  assert.equal(
    await bcrypt.compare("TestPassword123", h.accounts.get("leader41").passwordHash),
    true
  );
});

test("Leader cannot reuse current password", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .put("/api/dormitory-leader-accounts/me/password")
    .set("x-test-role", "dormitoryLeader")
    .set("x-test-uid", "leader-uid-41")
    .send({
      currentPassword: "TestPassword123",
      newPassword: "TestPassword123",
    });

  assert.equal(response.status, 400);
});

test("Leader cannot set a password shorter than 10 characters", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .put("/api/dormitory-leader-accounts/me/password")
    .set("x-test-role", "dormitoryLeader")
    .set("x-test-uid", "leader-uid-41")
    .send({
      currentPassword: "TestPassword123",
      newPassword: "short",
    });

  assert.equal(response.status, 400);
});

test("Inactive Leader cannot change own password", async () => {
  const h = createHarness();
  await seedAccount(h);
  h.accounts.get("leader41").active = false;

  const response = await request(h.app)
    .put("/api/dormitory-leader-accounts/me/password")
    .set("x-test-role", "dormitoryLeader")
    .set("x-test-uid", "leader-uid-41")
    .send({
      currentPassword: "TestPassword123",
      newPassword: "AnotherStrongPassword123",
    });

  assert.equal(response.status, 401);
});

test("Leader cannot change password using a mismatched Firebase UID", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .put("/api/dormitory-leader-accounts/me/password")
    .set("x-test-role", "dormitoryLeader")
    .set("x-test-uid", "another-user-uid")
    .send({
      currentPassword: "TestPassword123",
      newPassword: "AnotherStrongPassword123",
    });

  assert.equal(response.status, 401);
});

test("Admin cannot assign an invalid dormitory number", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .put("/api/dormitory-leader-accounts/leader41")
    .send({ dormitoryNumber: "999" });

  assert.equal(response.status, 400);
  assert.equal(h.accounts.get("leader41").dormitoryNumber, "41");
});

test("Admin cannot set an invalid account status", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .patch("/api/dormitory-leader-accounts/leader41/status")
    .send({ active: "false" });

  assert.equal(response.status, 400);
  assert.equal(h.accounts.get("leader41").active, true);
});

test("Admin cannot reset password with an invalid length", async () => {
  const h = createHarness();
  await seedAccount(h);

  const response = await request(h.app)
    .post("/api/dormitory-leader-accounts/leader41/reset-password")
    .send({ newPassword: "short" });

  assert.equal(response.status, 400);
});
