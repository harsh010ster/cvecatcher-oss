/**
 * Deletion emails over the contracts Mailer. Templates (to add to EmailTemplateKey and packages/notify, contract-change
 * request in the PR): `deletion-scheduled`, `deletion-completed`, `source-data-expiring`. Data carries ids, dates and
 * links only, never repo names or personal data.
 */
import type { EmailMessage, EmailTemplateKey, Mailer, TenantId } from '@cvecatcher/contracts';

export type ErasureTemplate = 'deletion-scheduled' | 'deletion-completed' | 'source-data-expiring';

export interface ErasureMailOptions {
  mailer: Pick<Mailer, 'send'>;
  /** Public API base URL (receipt downloads), e.g. https://api.example.com. */
  apiBaseUrl: string;
  /** Web app base URL (settings page with the undo button). */
  appBaseUrl: string;
  /** Workspace owners to warn about expiring source data. */
  owners(tenantId: TenantId): Promise<string[]>;
}

export class MailerErasureNotifier {
  constructor(private readonly o: ErasureMailOptions) {}

  private send(m: Omit<EmailMessage, 'template'> & { template: ErasureTemplate }): Promise<{ messageId: string }> {
    // TODO(contract-change WP-109): add the three templates to EmailTemplateKey; until then the key is cast.
    return this.o.mailer.send({ ...m, template: m.template as unknown as EmailTemplateKey });
  }

  private base(u: string): string {
    return u.replace(/\/+$/, '');
  }

  async scheduled(i: { requestId: string; scope: 'workspace' | 'account'; to: { userId: string }; executeAfter: string }): Promise<void> {
    await this.send({
      to: i.to, template: 'deletion-scheduled', idempotencyKey: `deletion-scheduled:${i.requestId}`,
      data: { scope: i.scope, executeAfter: i.executeAfter, undoUrl: `${this.base(this.o.appBaseUrl)}/settings/data` },
    });
  }

  async completed(i: { requestId: string; scope: 'workspace' | 'account'; to: { userId: string } | { email: string }; receiptId: string; receiptToken: string }): Promise<void> {
    const url = `${this.base(this.o.apiBaseUrl)}/v1/data/receipts/${encodeURIComponent(i.receiptId)}?token=${encodeURIComponent(i.receiptToken)}`;
    await this.send({ to: i.to, template: 'deletion-completed', idempotencyKey: `deletion-completed:${i.requestId}`, data: { scope: i.scope, receiptId: i.receiptId, receiptUrl: url } });
  }

  async sourceDataExpiring(i: { tenantId: TenantId; connectionId: string; provider: string; deleteAfter: string; repos: number }): Promise<number> {
    let n = 0;
    for (const userId of await this.o.owners(i.tenantId)) {
      await this.send({
        to: { userId }, template: 'source-data-expiring', idempotencyKey: `source-data-expiring:${i.tenantId}:${i.connectionId}:${i.deleteAfter}:${userId}`,
        data: { tenantId: i.tenantId, provider: i.provider, deleteAfter: i.deleteAfter, repos: i.repos, reconnectUrl: `${this.base(this.o.appBaseUrl)}/settings/connections` },
      });
      n++;
    }
    return n;
  }
}
