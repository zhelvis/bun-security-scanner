/**
 * Awaits an operation that must fail and returns the rejection reason.
 * Fails the test when the operation resolves instead.
 */
export async function rejection(operation: Promise<unknown>): Promise<unknown> {
  try {
    await operation;
  } catch (cause) {
    return cause;
  }

  throw new Error("expected the operation to reject, but it resolved");
}
