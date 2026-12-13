/** Shared result contract used by command operations and output formatters. */
export interface CliResult {
  readonly ok: boolean;
  readonly command: string;
  readonly message: string;
  readonly [key: string]: unknown;
}

export interface WriteOptions {
  readonly output?: string;
  readonly overwrite: boolean;
}

export interface JsonOption {
  readonly json: boolean;
}
