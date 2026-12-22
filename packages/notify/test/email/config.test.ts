import { describe, expect, it } from 'vitest';
import { emailConfigFromEnv, EmailConfigError } from '../../src/email/index.js';

const base = {
  VC_EMAIL_FROM: 'alerts@mail.cvecatcher.example', VC_EMAIL_COMPANY_NAME: 'Cvecatcher Ltd', VC_EMAIL_POSTAL_ADDRESS: '1 Example Street, Berlin',
  VC_APP_BASE_URL: 'https://app.cvecatcher.example', VC_EMAIL_UNSUBSCRIBE_SECRETS: 'a'.repeat(32) + ', ' + 'b'.repeat(40),
};

describe('emailConfigFromEnv', () => {
  it('reads each provider', () => {
    expect(emailConfigFromEnv({ ...base, VC_EMAIL_PROVIDER: 'postmark', VC_POSTMARK_SERVER_TOKEN: 't', VC_POSTMARK_MESSAGE_STREAM: 'outbound' }).provider)
      .toEqual({ provider: 'postmark', serverToken: 't', messageStream: 'outbound' });
    expect(emailConfigFromEnv({ ...base, VC_EMAIL_PROVIDER: 'resend', VC_RESEND_API_KEY: 'k' }).provider).toEqual({ provider: 'resend', apiKey: 'k' });
    expect(emailConfigFromEnv({ ...base, VC_EMAIL_PROVIDER: 'ses', VC_SES_REGION: 'eu-west-1', VC_SES_ACCESS_KEY_ID: 'a', VC_SES_SECRET_ACCESS_KEY: 's', VC_SES_SNS_TOPIC_ARNS: 'arn:1, arn:2' }).provider)
      .toEqual({ provider: 'ses', region: 'eu-west-1', accessKeyId: 'a', secretAccessKey: 's', snsTopicArns: ['arn:1', 'arn:2'] });
    expect(emailConfigFromEnv({ ...base, VC_EMAIL_PROVIDER: 'smtp', VC_SMTP_HOST: 'smtp.example', VC_SMTP_SECURE: 'true' }).provider)
      .toEqual({ provider: 'smtp', host: 'smtp.example', port: 465, secure: true });
    const c = emailConfigFromEnv({ ...base, VC_EMAIL_PROVIDER: 'resend', VC_RESEND_API_KEY: 'k' });
    expect(c.unsubscribe.secrets).toEqual(['a'.repeat(32), 'b'.repeat(40)]);
    expect(c.from).toEqual({ address: 'alerts@mail.cvecatcher.example', name: 'cvecatcher' });
  });

  it('company name defaults to "cvecatcher" and the postal address is optional', () => {
    const { VC_EMAIL_COMPANY_NAME: _c, VC_EMAIL_POSTAL_ADDRESS: _p, ...bare } = base;
    expect(emailConfigFromEnv({ ...bare, VC_EMAIL_PROVIDER: 'resend', VC_RESEND_API_KEY: 'k' }).sender).toEqual({ companyName: 'cvecatcher' });
    expect(emailConfigFromEnv({ ...bare, VC_EMAIL_PROVIDER: 'resend', VC_RESEND_API_KEY: 'k', VC_EMAIL_POSTAL_ADDRESS: '  ' }).sender).toEqual({ companyName: 'cvecatcher' });
    expect(emailConfigFromEnv({ ...base, VC_EMAIL_PROVIDER: 'resend', VC_RESEND_API_KEY: 'k' }).sender).toEqual({ companyName: 'Cvecatcher Ltd', postalAddress: '1 Example Street, Berlin' });
  });

  it('names the missing variable and never echoes values', () => {
    expect(() => emailConfigFromEnv({ ...base, VC_EMAIL_PROVIDER: 'postmark' })).toThrow('VC_POSTMARK_SERVER_TOKEN is not set');
    expect(() => emailConfigFromEnv({ ...base, VC_EMAIL_PROVIDER: 'mailgun' })).toThrow(EmailConfigError);
    expect(() => emailConfigFromEnv({ ...base, VC_EMAIL_PROVIDER: 'smtp', VC_SMTP_HOST: 'h', VC_SMTP_USERNAME: 'u' })).toThrow(/go together/);
    try {
      emailConfigFromEnv({ ...base, VC_EMAIL_PROVIDER: 'resend', VC_RESEND_API_KEY: 'k', VC_EMAIL_FROM: 'secret-but-bad-address' });
    } catch (e) {
      expect((e as Error).message).not.toContain('secret-but-bad-address');
    }
  });
});
