export type ConnectorResult =
  | { ok: true; data: unknown }
  | { ok: false; transient: boolean; statusCode?: number; message: string };

export interface GitHubConnector {
  call(toolName: string, payload: unknown): Promise<ConnectorResult>;
}
