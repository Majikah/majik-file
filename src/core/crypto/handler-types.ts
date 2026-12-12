/**
 * Shared types for crypto-agile Majik File handlers.
 */

/** A cryptographic primitive may be synchronous or asynchronous. */
export type MaybePromise<T> = T | Promise<T>;

/** Exact or bounded byte-length requirement declared by a handler. */
export type ByteLengthConstraint =
  | number
  | {
      readonly min: number;
      readonly max: number;
    };
