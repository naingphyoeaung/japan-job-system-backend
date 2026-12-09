import express from "express";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import { randomUUID } from "node:crypto";

const VALID_DORMITORIES = ["41", "47", "51", "53", "92", "85"];

const USERNAME_PATTERN = /^[a-z0-9][a-z0-9._-]{2,31}$/;
const MIN_PASSWORD_LENGTH = 10;
const MAX_PASSWORD_LENGTH = 128;

export function createDormitoryLeaderAccountsRouter({
  firestore,
  auth,
  FieldValue,
  verifyFirebaseToken,
  verifyAppCheckToken,
  requireAdmin,
}) {
  const router = express.Router();

  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
      success: false,
      message: "Too many login attempts. Please try again later.",
    },
  });

  function normalizeUsername(value) {
    return typeof value === "string"
      ? value.trim().toLowerCase()
      : "";
  }

  function validPassword(value) {
    return (
      typeof value === "string" &&
      value.length >= MIN_PASSWORD_LENGTH &&
      value.length <= MAX_PASSWORD_LENGTH
    );
  }

  function publicAccount(data, username) {
    return {
      username,
      dormitoryNumber: String(data.dormitoryNumber),
      active: data.active === true,
      createdAt: data.createdAt || null,
      updatedAt: data.updatedAt || null,
    };
  }

  function requireLeader(req, res, next) {
    if (req.authUser?.role !== "dormitoryLeader") {
      return res.status(403).json({
        success: false,
        message: "Dormitory Leader permission is required.",
      });
    }

    return next();
  }

  // LEADER LOGIN
  router.post(
    "/login",
    verifyAppCheckToken,
    loginLimiter,
    async (req, res) => {
      try {
        const username = normalizeUsername(req.body?.username);
        const password = req.body?.password;

        if (
          !USERNAME_PATTERN.test(username) ||
          typeof password !== "string" ||
          password.length > MAX_PASSWORD_LENGTH
        ) {
          return res.status(400).json({
            success: false,
            message: "Invalid username or password.",
          });
        }

        const accountRef = firestore
          .collection("dormitoryLeaderAccounts")
          .doc(username);

        let snapshot;

        try {
          snapshot = await accountRef.get();
        } catch (firestoreError) {
          console.error("Dormitory Leader login account lookup failed:", {
            code: firestoreError.code,
            message: firestoreError.message,
          });

          return res.status(503).json({
            success: false,
            message: "Login service is temporarily unavailable. Please try again.",
          });
        }

        if (!snapshot.exists) {
          return res.status(401).json({
            success: false,
            message: "Invalid username or password.",
          });
        }

        const account = snapshot.data();

        if (
          typeof account.passwordHash !== "string" ||
          !/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(account.passwordHash)
        ) {
          return res.status(401).json({
            success: false,
            message: "Invalid username or password.",
          });
        }

        const passwordMatches = await bcrypt.compare(
          password,
          account.passwordHash
        );

        if (!passwordMatches || account.active !== true) {
          return res.status(401).json({
            success: false,
            message: "Invalid username or password.",
          });
        }

        const dormitoryNumber = String(account.dormitoryNumber);

        if (
          typeof account.uid !== "string" ||
          !account.uid.trim() ||
          account.username !== username ||
          !VALID_DORMITORIES.includes(dormitoryNumber)
        ) {
          return res.status(403).json({
            success: false,
            message: "This account is not configured correctly.",
          });
        }

        const userRecord = await auth.getUser(account.uid);

        if (userRecord.disabled) {
          return res.status(401).json({
            success: false,
            message: "Invalid username or password.",
          });
        }

        const customToken = await auth.createCustomToken(
          account.uid,
          {
            role: "dormitoryLeader",
            dormitoryNumber,
            leaderUsername: username,
          }
        );

        return res.status(200).json({
          success: true,
          customToken,
          data: {
            username,
            dormitoryNumber,
          },
        });
      } catch (error) {
        console.error("Dormitory Leader login error:", error);

        return res.status(500).json({
          success: false,
          message: "Unable to sign in.",
        });
      }
    }
  );

  // ADMIN: LIST ACCOUNTS
  router.get(
    "/",
    verifyFirebaseToken,
    requireAdmin,
    async (req, res) => {
      try {
        const snapshot = await firestore
          .collection("dormitoryLeaderAccounts")
          .get();

        const accounts = snapshot.docs
          .map((doc) => publicAccount(doc.data(), doc.id))
          .sort((a, b) =>
            a.dormitoryNumber.localeCompare(b.dormitoryNumber)
          );

        return res.status(200).json({
          success: true,
          data: accounts,
        });
      } catch (error) {
        console.error("Dormitory Leader account list error:", error);

        return res.status(500).json({
          success: false,
          message: "Unable to load accounts.",
        });
      }
    }
  );

  // ADMIN: CREATE ACCOUNT
  router.post(
    "/",
    verifyFirebaseToken,
    requireAdmin,
    async (req, res) => {
      let createdUid = null;
      let accountCreated = false;

      try {
        const username = normalizeUsername(req.body?.username);
        const password = req.body?.password;
        const dormitoryNumber = String(
          req.body?.dormitoryNumber || ""
        );

        if (!USERNAME_PATTERN.test(username)) {
          return res.status(400).json({
            success: false,
            message: "Username must be 3-32 characters using letters, numbers, dots, underscores or hyphens.",
          });
        }

        if (!validPassword(password)) {
          return res.status(400).json({
            success: false,
            message: "Password must be 10-128 characters.",
          });
        }

        if (!VALID_DORMITORIES.includes(dormitoryNumber)) {
          return res.status(400).json({
            success: false,
            message: "Invalid dormitory number.",
          });
        }

        const accountRef = firestore
          .collection("dormitoryLeaderAccounts")
          .doc(username);

        const uid = `dl_${randomUUID().replace(/-/g, "")}`;
        const passwordHash = await bcrypt.hash(password, 12);

        await accountRef.create({
          uid,
          username,
          passwordHash,
          dormitoryNumber,
          active: true,
          createdAt: FieldValue.serverTimestamp(),
          updatedAt: FieldValue.serverTimestamp(),
        });

        accountCreated = true;

        await auth.createUser({
          uid,
          displayName: `Dormitory Leader ${username}`,
          disabled: false,
        });

        createdUid = uid;

        await auth.setCustomUserClaims(uid, {
          role: "dormitoryLeader",
          dormitoryNumber,
          leaderUsername: username,
        });

        return res.status(201).json({
          success: true,
          message: "Dormitory Leader account created successfully.",
          data: {
            username,
            dormitoryNumber,
            active: true,
          },
        });
      } catch (error) {
        if (accountCreated) {
          try {
            await firestore
              .collection("dormitoryLeaderAccounts")
              .doc(normalizeUsername(req.body?.username))
              .delete();
          } catch (rollbackError) {
            console.error("Account creation rollback failed:", rollbackError);
          }
        }

        if (createdUid) {
          try {
            await auth.deleteUser(createdUid);
          } catch (rollbackError) {
            console.error("Firebase user rollback failed:", rollbackError);
          }
        }

        if (error.code === 6 || error.code === "already-exists") {
          return res.status(409).json({
            success: false,
            message: "This username is already in use.",
          });
        }

        console.error("Dormitory Leader account creation error:", error);

        return res.status(500).json({
          success: false,
          message: "Unable to create account.",
        });
      }
    }
  );

  // ADMIN: DELETE ACCOUNT
  router.delete(
    "/:username",
    verifyFirebaseToken,
    requireAdmin,
    async (req, res) => {
      try {
        const username = normalizeUsername(req.params.username);

        if (!USERNAME_PATTERN.test(username)) {
          return res.status(400).json({
            success: false,
            message: "Invalid username.",
          });
        }

        const accountRef = firestore
          .collection("dormitoryLeaderAccounts")
          .doc(username);

        let snapshot;

        try {
          snapshot = await accountRef.get();
        } catch (firestoreError) {
          console.error("Dormitory Leader account deletion lookup failed:", {
            code: firestoreError.code,
            message: firestoreError.message,
          });

          return res.status(503).json({
            success: false,
            message: "Account deletion service is temporarily unavailable. Please try again.",
          });
        }

        if (!snapshot.exists) {
          return res.status(404).json({
            success: false,
            message: "Account not found.",
          });
        }

        const account = snapshot.data();

        if (account.username !== username || typeof account.uid !== "string" || !account.uid.trim()) {
          return res.status(409).json({
            success: false,
            message: "Account is not configured correctly.",
          });
        }

        // Disable and revoke access before deleting account data.
        try {
          await auth.updateUser(account.uid, { disabled: true });
          await auth.revokeRefreshTokens(account.uid);
        } catch (authError) {
          if (authError.code !== "auth/user-not-found") {
            throw authError;
          }
        }

        // Remove the Firestore account before deleting the Auth user.
        await accountRef.delete();

        try {
          await auth.deleteUser(account.uid);
        } catch (authError) {
          // A missing Auth user is already considered deleted.
          if (authError.code !== "auth/user-not-found") {
            console.error(
              "Firebase user cleanup required after Firestore account deletion:",
              {
                username,
                uid: account.uid,
                code: authError.code,
                message: authError.message,
              }
            );

            return res.status(200).json({
              success: true,
              message: "Account access has been removed. Firebase user cleanup is pending.",
              cleanupPending: true,
            });
          }
        }

        return res.status(200).json({
          success: true,
          message: "Dormitory Leader account deleted successfully.",
        });
      } catch (error) {
        console.error("Dormitory Leader account deletion error:", error);

        return res.status(500).json({
          success: false,
          message: "Unable to delete account. Please verify the account before retrying.",
        });
      }
    }
  );
  // ADMIN: CHANGE DORMITORY ASSIGNMENT
  router.put(
    "/:username",
    verifyFirebaseToken,
    requireAdmin,
    async (req, res) => {
      let accountRef = null;
      let previousDormitoryNumber = null;
      let accountUid = null;
      let firestoreUpdated = false;
      let previousCustomClaims = null;
      let claimsUpdated = false;

      try {
        const username = normalizeUsername(req.params.username);
        const dormitoryNumber = String(req.body?.dormitoryNumber || "");

        if (!USERNAME_PATTERN.test(username)) {
          return res.status(400).json({
            success: false,
            message: "Invalid username.",
          });
        }

        if (!VALID_DORMITORIES.includes(dormitoryNumber)) {
          return res.status(400).json({
            success: false,
            message: "Invalid dormitory number.",
          });
        }

        accountRef = firestore
          .collection("dormitoryLeaderAccounts")
          .doc(username);

        let snapshot;

        try {
          snapshot = await accountRef.get();
        } catch (firestoreError) {
          console.error("Dormitory Leader assignment lookup failed:", {
            code: firestoreError.code,
            message: firestoreError.message,
          });

          return res.status(503).json({
            success: false,
            message: "Assignment service is temporarily unavailable. Please try again.",
          });
        }

        if (!snapshot.exists) {
          return res.status(404).json({
            success: false,
            message: "Account not found.",
          });
        }

        const account = snapshot.data();
        accountUid = account.uid;
        previousDormitoryNumber = String(account.dormitoryNumber);

        if (account.username !== username || typeof accountUid !== "string" || !accountUid.trim() || !VALID_DORMITORIES.includes(previousDormitoryNumber)) {
          return res.status(409).json({
            success: false,
            message: "Account assignment is not configured correctly.",
          });
        }

        if (previousDormitoryNumber === dormitoryNumber) {
          return res.status(200).json({
            success: true,
            message: "This account is already assigned to that dormitory.",
          });
        }

        const userRecord = await auth.getUser(accountUid);
        previousCustomClaims = userRecord.customClaims || {};

        await accountRef.update({
          dormitoryNumber,
          updatedAt: FieldValue.serverTimestamp(),
        });
        firestoreUpdated = true;

        await auth.setCustomUserClaims(accountUid, {
          ...previousCustomClaims,
          role: "dormitoryLeader",
          dormitoryNumber,
          leaderUsername: username,
        });
        claimsUpdated = true;

        await auth.revokeRefreshTokens(accountUid);

        return res.status(200).json({
          success: true,
          message: "Dormitory assignment updated. The Leader must sign in again.",
        });
      } catch (error) {
        if (claimsUpdated && accountUid && previousCustomClaims !== null) {
          try {
            await auth.setCustomUserClaims(accountUid, previousCustomClaims);
          } catch (rollbackError) {
            console.error("Firebase custom claims rollback failed:", rollbackError);
          }
        }

        if (firestoreUpdated && accountRef && previousDormitoryNumber) {
          try {
            await accountRef.update({
              dormitoryNumber: previousDormitoryNumber,
              updatedAt: FieldValue.serverTimestamp(),
            });
          } catch (rollbackError) {
            console.error("Dormitory assignment rollback failed:", rollbackError);
          }
        }

        console.error("Dormitory Leader assignment update error:", error);

        return res.status(500).json({
          success: false,
          message: "Unable to update dormitory assignment. Please verify the account before retrying.",
        });
      }
    }
  );
  // ADMIN: RESET PASSWORD
  router.post(
    "/:username/reset-password",
    verifyFirebaseToken,
    requireAdmin,
    async (req, res) => {
      try {
        const username = normalizeUsername(req.params.username);
        const newPassword = req.body?.newPassword;

        if (!USERNAME_PATTERN.test(username)) {
          return res.status(400).json({
            success: false,
            message: "Invalid username.",
          });
        }

        if (!validPassword(newPassword)) {
          return res.status(400).json({
            success: false,
            message: "Password must be 10-128 characters.",
          });
        }

        const accountRef = firestore
          .collection("dormitoryLeaderAccounts")
          .doc(username);

        let snapshot;

        try {
          snapshot = await accountRef.get();
        } catch (firestoreError) {
          console.error("Dormitory Leader password reset account lookup failed:", {
            code: firestoreError.code,
            message: firestoreError.message,
          });

          return res.status(503).json({
            success: false,
            message: "Password reset service is temporarily unavailable. Please try again.",
          });
        }

        if (!snapshot.exists) {
          return res.status(404).json({
            success: false,
            message: "Account not found.",
          });
        }

        const account = snapshot.data();

        if (typeof account.uid !== "string" || !account.uid) {
          return res.status(409).json({
            success: false,
            message: "Account is not configured correctly.",
          });
        }

        const passwordHash = await bcrypt.hash(newPassword, 12);

        // Revoke existing sessions before saving the new password.
        await auth.revokeRefreshTokens(account.uid);

        await accountRef.update({
          passwordHash,
          updatedAt: FieldValue.serverTimestamp(),
        });

        return res.status(200).json({
          success: true,
          message: "Password reset successfully. The Leader must sign in again.",
        });
      } catch (error) {
        console.error("Dormitory Leader password reset error:", error);

        return res.status(500).json({
          success: false,
          message: "Unable to reset password. Please verify the account before retrying.",
        });
      }
    }
  );
  // ADMIN: ACTIVATE / DEACTIVATE ACCOUNT
  router.patch(
    "/:username/status",
    verifyFirebaseToken,
    requireAdmin,
    async (req, res) => {
      let accountRef = null;
      let previousActive = null;
      let previousDisabled = null;
      let accountUid = null;
      let authUpdated = false;
      let firestoreUpdated = false;

      try {
        const username = normalizeUsername(req.params.username);
        const active = req.body?.active;

        if (!USERNAME_PATTERN.test(username)) {
          return res.status(400).json({
            success: false,
            message: "Invalid username.",
          });
        }

        if (typeof active !== "boolean") {
          return res.status(400).json({
            success: false,
            message: "A valid active status is required.",
          });
        }

        accountRef = firestore
          .collection("dormitoryLeaderAccounts")
          .doc(username);

        let snapshot;

        try {
          snapshot = await accountRef.get();
        } catch (firestoreError) {
          console.error("Dormitory Leader status account lookup failed:", {
            code: firestoreError.code,
            message: firestoreError.message,
          });

          return res.status(503).json({
            success: false,
            message: "Account status service is temporarily unavailable. Please try again.",
          });
        }

        if (!snapshot.exists) {
          return res.status(404).json({
            success: false,
            message: "Account not found.",
          });
        }

        const account = snapshot.data();
        accountUid = account.uid;
        previousActive = account.active === true;

        if (account.username !== username || typeof accountUid !== "string" || !accountUid.trim()) {
          return res.status(409).json({
            success: false,
            message: "Account is not configured correctly.",
          });
        }

        const userRecord = await auth.getUser(accountUid);
        previousDisabled = userRecord.disabled === true;

        if (previousActive === active && previousDisabled === !active) {
          return res.status(200).json({
            success: true,
            message: active
              ? "Account is already active."
              : "Account is already deactivated.",
          });
        }

        // Disable first to prevent new sign-ins before updating Firestore.
        await auth.updateUser(accountUid, {
          disabled: !active,
        });
        authUpdated = true;

        if (!active) {
          await auth.revokeRefreshTokens(accountUid);
        }

        await accountRef.update({
          active,
          updatedAt: FieldValue.serverTimestamp(),
        });
        firestoreUpdated = true;

        return res.status(200).json({
          success: true,
          message: active
            ? "Account activated successfully."
            : "Account deactivated successfully.",
        });
      } catch (error) {
        if (authUpdated && accountUid && previousDisabled !== null) {
          try {
            await auth.updateUser(accountUid, {
              disabled: previousDisabled,
            });
          } catch (rollbackError) {
            console.error("Firebase account status rollback failed:", rollbackError);
          }
        }

        if (firestoreUpdated && accountRef && previousActive !== null) {
          try {
            await accountRef.update({
              active: previousActive,
              updatedAt: FieldValue.serverTimestamp(),
            });
          } catch (rollbackError) {
            console.error("Firestore account status rollback failed:", rollbackError);
          }
        }

        console.error("Dormitory Leader status update error:", error);

        return res.status(500).json({
          success: false,
          message: "Unable to update account status. Please verify the account before retrying.",
        });
      }
    }
  );
  // LEADER: CHANGE OWN PASSWORD
  router.put(
    "/me/password",
    verifyFirebaseToken,
    requireLeader,
    async (req, res) => {
      try {
        const username = normalizeUsername(
          req.authUser?.leaderUsername
        );

        if (!USERNAME_PATTERN.test(username)) {
          return res.status(403).json({
            success: false,
            message: "Account is unavailable.",
          });
        }
        const currentPassword = req.body?.currentPassword;
        const newPassword = req.body?.newPassword;

        if (!validPassword(newPassword) || (typeof currentPassword === "string" && currentPassword === newPassword)) {
          return res.status(400).json({
            success: false,
            message: "New password must be 10-128 characters and must differ from the current password.",
          });
        }

        const accountRef = firestore
          .collection("dormitoryLeaderAccounts")
          .doc(username);

        let snapshot;

        try {
          snapshot = await accountRef.get();
        } catch (firestoreError) {
          console.error("Dormitory Leader own-password account lookup failed:", {
            code: firestoreError.code,
            message: firestoreError.message,
          });

          return res.status(503).json({
            success: false,
            message: "Password change service is temporarily unavailable. Please try again.",
          });
        }

        if (!snapshot.exists) {
          return res.status(403).json({
            success: false,
            message: "Account is unavailable.",
          });
        }

        const account = snapshot.data();

        if (
          account.active !== true ||
          account.username !== username ||
          account.uid !== req.authUser.uid ||
          typeof currentPassword !== "string" ||
          typeof account.passwordHash !== "string" ||
          !/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(account.passwordHash) ||
          !(await bcrypt.compare(currentPassword, account.passwordHash))
        ) {
          return res.status(401).json({
            success: false,
            message: "Current password is incorrect.",
          });
        }

        const passwordHash = await bcrypt.hash(newPassword, 12);

        // Revoke existing sessions before saving the new password.
        await auth.revokeRefreshTokens(account.uid);

        await accountRef.update({
          passwordHash,
          updatedAt: FieldValue.serverTimestamp(),
        });

        return res.status(200).json({
          success: true,
          message: "Password changed successfully. Please sign in again.",
        });
      } catch (error) {
        console.error("Dormitory Leader password change error:", error);

        return res.status(500).json({
          success: false,
          message: "Unable to change password.",
        });
      }
    }
  );

  return router;
}
