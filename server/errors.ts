/** An error with a stable code and HTTP status for API replies. */
export class OpenShieldError extends Error {
  readonly code: string;
  readonly status: number;
  readonly blockIds?: string[];

  constructor(code: string, status: number, message: string, blockIds?: string[]) {
    super(message);
    this.name = 'OpenShieldError';
    this.code = code;
    this.status = status;
    this.blockIds = blockIds;
  }
}
