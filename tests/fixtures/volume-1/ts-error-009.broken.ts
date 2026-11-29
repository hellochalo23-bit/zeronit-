export async function processUserCheckout(prisma, userId) {
  return prisma.$transaction(async (tx) => {
    await tx.order.create({ data: { userId } });
    try {
      await tx.paymentLedger.create({ data: { status: 'PAID' } });
    } catch (error) {
      // Swallowed failure allows the callback to fulfill.
    }
  });
}

export async function processPayment(amount) {
  try {
    fs.statSync('/tmp/cache');
    await doCharge(amount);
  } catch {}
}
