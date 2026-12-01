
import dotenv from "dotenv";
import {
  initializeApp,
  cert,
} from "firebase-admin/app";
import {
  getFirestore,
  FieldValue,
} from "firebase-admin/firestore";

dotenv.config();

const projectId = process.env.FIREBASE_PROJECT_ID;
const clientEmail = process.env.FIREBASE_CLIENT_EMAIL;
const privateKey = process.env.FIREBASE_PRIVATE_KEY;

if (!projectId || !clientEmail || !privateKey) {
  throw new Error("Firebase credentials are missing.");
}

const app = initializeApp({
  credential: cert({
    projectId,
    clientEmail,
    privateKey: privateKey
      .replace(/\\n/g, "\n")
      .replace(/^["']|["']$/g, "")
      .trim(),
  }),
});

const firestore = getFirestore(app);

const CATEGORY_FEES = {
  school: 300000,
  "non-school": 200000,
};

function getMyanmarMonth() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Yangon",
    year: "numeric",
    month: "2-digit",
  }).formatToParts(new Date());

  const year = parts.find((p) => p.type === "year").value;
  const month = parts.find((p) => p.type === "month").value;

  return `${year}-${month}`;
}

function isValidMonth(value) {
  return (
    typeof value === "string" &&
    /^\d{4}-(0[1-9]|1[0-2])$/.test(value)
  );
}

function getBillingMonths(startMonth, endMonth) {
  const months = [];

  let [year, month] = startMonth.split("-").map(Number);

  while (true) {
    const value = `${year}-${String(month).padStart(2, "0")}`;

    if (value > endMonth) break;

    months.push(value);

    month++;

    if (month > 12) {
      month = 1;
      year++;
    }

    if (months.length > 499) {
      throw new Error("Billing period exceeds the allowed limit.");
    }
  }

  return months;
}

// Select the category applicable to a specific billing month.
function getCategoryForMonth(profile, billingMonth) {
  const history = Array.isArray(
    profile.paymentCategoryHistory
  )
    ? profile.paymentCategoryHistory
    : [];

  const applicableChanges = history
    .filter((entry) => {
      return (
        entry &&
        isValidMonth(entry.effectiveMonth) &&
        entry.effectiveMonth <= billingMonth &&
        Object.prototype.hasOwnProperty.call(
          CATEGORY_FEES,
          entry.paymentCategory
        )
      );
    })
    .sort((a, b) =>
      a.effectiveMonth.localeCompare(b.effectiveMonth)
    );

  // The latest scheduled category takes priority.
  if (applicableChanges.length > 0) {
    const latestChange =
      applicableChanges[applicableChanges.length - 1];

    return {
      paymentCategory: latestChange.paymentCategory,
      monthlyFee: CATEGORY_FEES[
        latestChange.paymentCategory
      ],
    };
  }

  // Otherwise, use the original profile category.
  if (
    Object.prototype.hasOwnProperty.call(
      CATEGORY_FEES,
      profile.paymentCategory
    )
  ) {
    return {
      paymentCategory: profile.paymentCategory,
      monthlyFee: CATEGORY_FEES[
        profile.paymentCategory
      ],
    };
  }

  // No category is applicable for this month.
  return null;
}

async function generateMonthlyBilling() {
  const currentMonth = getMyanmarMonth();

  console.log(`Starting monthly billing: ${currentMonth}`);

  const profilesSnapshot = await firestore
    .collection("paymentProfiles")
    .where("status", "==", "Active")
    .get();

  let createdCount = 0;
  let skippedCount = 0;
  let failedCount = 0;

  for (const profileDoc of profilesSnapshot.docs) {
    const profile = profileDoc.data();
    const studentId = profileDoc.id;
    const startMonth = profile.billingStartMonth;

    if (!isValidMonth(startMonth)) {
      skippedCount++;

      console.warn(
        `Invalid billing start month: ${studentId}`
      );

      continue;
    }

    const lastChargeMonth =
      profile.lastChargeMonth || null;

    if (
      lastChargeMonth &&
      !isValidMonth(lastChargeMonth)
    ) {
      skippedCount++;

      console.warn(
        `Invalid last charge month: ${studentId}`
      );

      continue;
    }

    const endMonth =
      lastChargeMonth && lastChargeMonth < currentMonth
        ? lastChargeMonth
        : currentMonth;

    if (startMonth > endMonth) {
      skippedCount++;
      continue;
    }

    const months = getBillingMonths(
      startMonth,
      endMonth
    );

    for (const billingMonth of months) {
      const categoryData = getCategoryForMonth(
        profile,
        billingMonth
      );

      // Skip months without an assigned category.
      if (!categoryData) {
        skippedCount++;

        console.log(
          `No category assigned: ${studentId} ${billingMonth}`
        );

        continue;
      }

      const {
        paymentCategory,
        monthlyFee,
      } = categoryData;

      const recordRef = firestore
        .collection("paymentRecords")
        .doc(`${studentId}_${billingMonth}`);

      const profileRef = firestore
        .collection("paymentProfiles")
        .doc(studentId);

      try {
        const created = await firestore.runTransaction(
          async (transaction) => {
            const latestProfileSnapshot =
              await transaction.get(profileRef);

            if (
              !latestProfileSnapshot.exists ||
              latestProfileSnapshot.data().status !== "Active"
            ) {
              return false;
            }

            transaction.create(recordRef, {
              studentId,
              studentName: profile.studentName || "",
              dormitoryNumber: profile.dormitoryNumber || "",
              billingMonth,
              paymentCategory,
              monthlyFee,
              paidAmount: 0,
              balance: monthlyFee,
              status: "Unpaid",
              createdAt: FieldValue.serverTimestamp(),
              updatedAt: FieldValue.serverTimestamp(),
            });

            return true;
          }
        );

        if (created) {
          createdCount++;
        } else {
          skippedCount++;
        }
      } catch (error) {
        if (
          error.code === 6 ||
          error.code === "already-exists"
        ) {
          skippedCount++;
        } else {
          failedCount++;

          console.error(
            `Failed: ${studentId} ${billingMonth}`,
            error.message
          );
        }
      }
    }
  }



  console.log("Monthly billing completed.");

  console.log({
    currentMonth,
    activeProfiles: profilesSnapshot.size,
    createdCount,
    skippedCount,
    failedCount,
  });

  if (failedCount > 0) {
    throw new Error("Some monthly billing records failed.");
  }
}

generateMonthlyBilling()
  .then(async () => {
    await app.delete();
    process.exit(0);
  })
  .catch(async (error) => {
    console.error("Monthly billing job failed:", error);
    await app.delete();
    process.exit(1);
  });
