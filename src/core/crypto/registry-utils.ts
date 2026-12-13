import type { ByteLengthConstraint } from "./handler-types.js";

export function assertByteArray(
  value: unknown,
  field: string,
): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${field} must be a Uint8Array`);
  }
}

export function assertPositiveInteger(value: number, field: string): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(`${field} must be a positive safe integer`);
  }
}

export function assertByteLengthConstraint(
  constraint: ByteLengthConstraint,
  field: string,
): void {
  if (typeof constraint === "number") {
    assertPositiveInteger(constraint, field);
    return;
  }

  if (
    !constraint ||
    !Number.isSafeInteger(constraint.min) ||
    !Number.isSafeInteger(constraint.max) ||
    constraint.min <= 0 ||
    constraint.max < constraint.min
  ) {
    throw new TypeError(`${field} must declare a positive exact or bounded byte length`);
  }
}

export function matchesByteLengthConstraint(
  length: number,
  constraint: ByteLengthConstraint,
): boolean {
  return typeof constraint === "number"
    ? length === constraint
    : length >= constraint.min && length <= constraint.max;
}

export function assertNonEmptyString(value: string, field: string): void {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new TypeError(`${field} must be a non-empty string`);
  }
}
