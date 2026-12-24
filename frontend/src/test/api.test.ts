import { describe, expect, it, vi } from 'vitest';
import { api, ApiError, validateApiBaseUrl } from '../services/api';

describe('validateApiBaseUrl', () => {
  it('accepts localhost and 127.0.0.1 URLs and strips trailing slashes', () => {
    expect(validateApiBaseUrl('http://127.0.0.1:8000/')).toBe('http://127.0.0.1:8000');
    expect(validateApiBaseUrl('http://localhost:9000///')).toBe('http://localhost:9000');
  });

  it('rejects untrusted hosts, embedded credentials, and non-http protocols', () => {
    expect(() => validateApiBaseUrl('https://evil.example.com:8000')).toThrow(/Untrusted API host/);
    expect(() => validateApiBaseUrl('http://user:pass@127.0.0.1:8000')).toThrow(/credentials/);
    expect(() => validateApiBaseUrl('ftp://127.0.0.1:8000')).toThrow(/http/);
    expect(() => validateApiBaseUrl('')).toThrow(/empty/);
  });
});

describe('ApiClient unauthorized handling', () => {
  it('clears stored token and emits unauthorized event on 401 response', async () => {
    api.setToken('expired-jwt');
    const listener = vi.fn();
    const unsub = api.onUnauthorized(listener);

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: 'Token expired' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      })
    );

    await expect(api.getMe()).rejects.toBeInstanceOf(ApiError);
    expect(api.getToken()).toBeNull();
    expect(listener).toHaveBeenCalledTimes(1);

    unsub();
  });

  it('surfaces backend offline as ApiError with isNetworkOffline=true', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('Failed to fetch'));

    try {
      await api.getHealth();
      expect.unreachable('Expected ApiError');
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      expect((err as ApiError).isNetworkOffline).toBe(true);
      expect((err as ApiError).message).toBe('Backend Offline');
    }
  });
});
