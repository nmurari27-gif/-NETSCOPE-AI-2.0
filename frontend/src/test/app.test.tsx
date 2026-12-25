import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from '../App';
import { ErrorBoundary } from '../components/ErrorBoundary';

let mockAuthenticated = false;

function mockBackendFetch(overrides?: {
  authenticated?: boolean;
  isAdmin?: boolean;
  scanHistoryStatus?: number;
  cloudConfigured?: boolean;
}) {
  const authenticated = overrides?.authenticated ?? false;
  const isAdmin = overrides?.isAdmin ?? true;
  const scanHistoryStatus = overrides?.scanHistoryStatus ?? 200;
  const cloudConfigured = overrides?.cloudConfigured ?? false;

  mockAuthenticated = authenticated;

  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

    if (url.endsWith('/')) {
      return jsonResponse({ status: 'online', platform: 'Netscope AI', version: '2.0.0' });
    }
    if (url.includes('/auth/me')) {
      if (!mockAuthenticated) return jsonResponse({ detail: 'Unauthorized' }, 401);
      return jsonResponse({
        id: 1,
        email: 'admin@netscope.local',
        is_active: true,
        is_admin: isAdmin,
        created_at: '2026-01-01T00:00:00Z',
      });
    }
    if (url.includes('/scan/history')) {
      if (scanHistoryStatus !== 200) {
        return jsonResponse({ detail: 'Database error loading scans' }, scanHistoryStatus);
      }
      return jsonResponse([
        {
          id: 'scan-1234567890',
          target: '127.0.0.1',
          target_type: 'ip',
          status: 'completed',
          created_at: '2026-12-20T10:00:00Z',
          completed_at: '2026-12-20T10:00:05Z',
          open_ports_count: 2,
        },
      ]);
    }
    if (url.includes('/scan/scan-1234567890')) {
      return jsonResponse({
        id: 'scan-1234567890',
        target: '127.0.0.1',
        target_type: 'ip',
        status: 'completed',
        created_at: '2026-12-20T10:00:00Z',
        results: [
          {
            id: 1,
            ip_address: '127.0.0.1',
            port: 8000,
            protocol: 'tcp',
            state: 'open',
            service: 'http-alt',
            banner: 'HTTP/1.1 200 OK',
            scanned_at: '2026-12-20T10:00:03Z',
          },
        ],
      });
    }
    if (url.includes('/captures/status')) {
      return jsonResponse({
        tshark_available: true,
        tshark_version: 'TShark 4.4',
        active_engine: 'tshark',
        sample_available: true,
        sample_filename: 'sample_capture.pcap',
        max_file_size_mb: 100,
      });
    }
    if (url.includes('/captures/interfaces')) {
      return jsonResponse([
        { id: '1', device: '\\Device\\NPF_Loopback', name: 'Loopback', is_loopback: true },
      ]);
    }
    if (url.includes('/captures/live/status')) {
      return jsonResponse({ active: false, packets_captured: 0, bytes_captured: 0, duration_seconds: 0 });
    }
    if (url.includes('/captures/cap-1/packets')) {
      return jsonResponse({
        capture_id: 'cap-1',
        total_packets: 1,
        filtered_total: 1,
        page: 1,
        page_size: 25,
        total_pages: 1,
        packets: [
          {
            id: 101,
            frame_number: 1,
            timestamp: 0.001,
            protocol: 'TCP',
            source_ip: '127.0.0.1',
            source_port: 54321,
            dest_ip: '127.0.0.1',
            dest_port: 8000,
            length: 74,
            tcp_flags: 'SYN',
            info: '54321 -> 8000 [SYN]',
          },
        ],
      });
    }
    if (url.includes('/captures/cap-1')) {
      return jsonResponse({
        capture_id: 'cap-1',
        filename: 'test.pcapng',
        file_size_bytes: 1024,
        engine: 'tshark',
        tshark_available: true,
        analyzed_at: '2026-12-20T10:00:00Z',
        total_packets: 1,
        total_bytes: 74,
        duration_seconds: 1.0,
        severity: 'LOW',
        source_ips: [{ ip: '127.0.0.1', packet_count: 1, bytes: 74 }],
        dest_ips: [{ ip: '127.0.0.1', packet_count: 1, bytes: 74 }],
        protocols: [{ protocol: 'TCP', count: 1, percentage: 100 }],
        tcp_stats: { total_packets: 1, syn_count: 1, syn_ack_count: 0, rst_count: 0, fin_count: 0, unique_dst_ports: [8000] },
        udp_stats: { total_packets: 0, unique_dst_ports: [] },
        dns_stats: { total_queries: 0, unique_domains: [], top_domains: [] },
        http_stats: { total_requests: 0, methods: {}, hosts: [], uris: [] },
        suspicious_activity: [],
        packets_preview: [],
      });
    }
    if (url.includes('/chat/cloud/status')) {
      if (!cloudConfigured) {
        return jsonResponse({ cloud_configured: false, approval_required: true });
      }
      return jsonResponse({
        cloud_configured: true,
        provider: 'gemini',
        model: 'gemini-3.8-flash',
        approval_required: true,
        privacy_warning: 'Unpaid Gemini API content may be used to improve Google products.',
        usage: {
          requests_last_minute: 0,
          requests_today: 0,
          requests_per_minute: 4,
          requests_per_day: 18,
        },
      });
    }
    if (url.includes('/chat/cloud/preview')) {
      return jsonResponse({
        session_id: 'cloud-session-1',
        provider: 'gemini',
        model: 'gemini-3.8-flash',
        privacy_warning:
          'Unpaid Gemini API content may be used to improve Google products. You must be 18 years or older.',
        preview_digest: 'a'.repeat(64),
        sanitized_messages: [{ role: 'user', content: 'What devices are connected?' }],
        sanitized_context:
          '<<<UNTRUSTED_NETWORK_EVIDENCE_BEGIN>>>\nSource IP: 192.168.1.10\n<<<UNTRUSTED_NETWORK_EVIDENCE_END>>>',
        max_output_tokens: 1024,
        notice: 'Approval applies only to this exact sanitized preview, investigation and provider.',
      });
    }
    if (url.includes('/chat/cloud/consent')) {
      let approve = false;
      try {
        approve = Boolean(JSON.parse(String(init?.body ?? '{}')).approve);
      } catch {
        approve = false;
      }
      return jsonResponse({
        session_id: 'cloud-session-1',
        provider: 'gemini',
        status: approve ? 'approved' : 'rejected',
        message: approve
          ? 'Transmission approved for this exact sanitized preview.'
          : 'Transmission rejected. Local network analysis remains available.',
      });
    }
    if (url.endsWith('/chat')) {
      let parsed: { session_id?: string } = {};
      try {
        parsed = JSON.parse(String(init?.body ?? '{}'));
      } catch {
        parsed = {};
      }
      return jsonResponse({
        session_id: parsed.session_id || 'session-1',
        reply: 'Local analysis only response.',
        message: {
          id: 900,
          role: 'assistant',
          content: 'Local analysis only response.',
          created_at: '2026-12-20T10:00:10Z',
        },
      });
    }
    if (url.includes('/captures')) {
      return jsonResponse([
        {
          capture_id: 'cap-1',
          filename: 'test.pcapng',
          file_size_bytes: 1024,
          engine: 'tshark',
          total_packets: 1,
          total_bytes: 74,
          duration_seconds: 1.0,
          severity: 'LOW',
          findings_count: 0,
          created_at: '2026-12-20T10:00:00Z',
        },
      ]);
    }

    return jsonResponse({ detail: `Unhandled mock URL: ${url}` }, 404);
  });
}

function jsonResponse(body: unknown, status: number = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('App navigation and UI integrity', () => {
  it('navigates across all 6 pages without crashing', async () => {
    const user = userEvent.setup();
    mockBackendFetch({ authenticated: true });

    render(<App />);
    expect(await screen.findByText(/Welcome back, Investigator/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Network Monitor' }));
    expect(await screen.findByRole('heading', { name: 'Network Monitor' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Upload Capture' }));
    expect(await screen.findByRole('heading', { name: 'Upload Network Capture' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Reports' }));
    expect(await screen.findByRole('heading', { name: 'Security Reports' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Settings' }));
    expect(await screen.findByRole('heading', { name: 'Settings' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'About' }));
    expect(await screen.findByRole('heading', { name: 'About NETSCOPE AI' })).toBeInTheDocument();
  });

  it('disables AI chat chips and input when signed out', async () => {
    const user = userEvent.setup();
    mockBackendFetch({ authenticated: false });

    render(<App />);
    await user.click(screen.getByRole('button', { name: 'Network Monitor' }));
    expect(await screen.findByRole('heading', { name: 'Network Monitor' })).toBeInTheDocument();

    expect(screen.getByRole('button', { name: 'Connected Devices' })).toBeDisabled();
    expect(screen.getByLabelText('Ask AI Network Assistant')).toBeDisabled();
  });

  it('shows validation error for invalid ports in Dashboard Scan modal', async () => {
    const user = userEvent.setup();
    mockBackendFetch({ authenticated: true });

    render(<App />);
    expect(await screen.findByText('127.0.0.1')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Scan Network/i }));
    const portsInput = screen.getByLabelText(/Ports to Probe/i);
    await user.clear(portsInput);
    await user.type(portsInput, '80, abc, 99999');
    await user.click(screen.getByRole('button', { name: 'Start Port Scan' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(/Invalid port 'abc'/i);
  });

  it('displays error banner when scan history API fails', async () => {
    mockBackendFetch({ authenticated: true, scanHistoryStatus: 500 });

    render(<App />);
    expect(await screen.findByRole('alert')).toHaveTextContent(/Database error loading scans/i);
  });

  it('renders ErrorBoundary fallback when a child component throws', () => {
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const Broken: React.FC = () => {
      throw new Error('Boom render crash');
    };

    render(
      <ErrorBoundary>
        <Broken />
      </ErrorBoundary>
    );

    expect(screen.getByRole('alert')).toHaveTextContent('Boom render crash');
    expect(screen.getByRole('button', { name: /Retry View/i })).toBeInTheDocument();
    consoleSpy.mockRestore();
  });

  it('opens Clear All Packets confirmation dialog and respects Cancel', async () => {
    const user = userEvent.setup();
    mockBackendFetch({ authenticated: true });

    render(<App />);
    await user.click(screen.getByRole('button', { name: 'Network Monitor' }));
    await waitFor(() => {
      expect(screen.getByText('54321 -> 8000 [SYN]')).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /CLEAR ALL PACKETS/i }));
    expect(screen.getByRole('dialog')).toHaveTextContent(/Clear All Captured Packets/i);
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('shows sanitized cloud preview before sending and supports rejection to local analysis', async () => {
    const user = userEvent.setup();
    const fetchSpy = mockBackendFetch({ authenticated: true, cloudConfigured: true });

    render(<App />);
    await user.click(screen.getByRole('button', { name: 'Network Monitor' }));
    expect(await screen.findByRole('heading', { name: 'Network Monitor' })).toBeInTheDocument();

    await user.type(screen.getByLabelText('Ask AI Network Assistant'), 'What devices are connected?');
    await user.click(
      screen.getByRole('button', { name: 'Send message to AI Network Assistant' })
    );

    const preview = await screen.findByRole('region', {
      name: /Cloud evidence preview and consent/i,
    });
    expect(preview).toHaveTextContent(/gemini-3.8-flash/i);
    expect(await screen.findByText(/Cloud: gemini · gemini-3.8-flash/i)).toBeInTheDocument();
    expect(preview).toHaveTextContent(/Unpaid Gemini API content may be used to improve Google products/i);
    expect(preview).toHaveTextContent(/UNTRUSTED_NETWORK_EVIDENCE_BEGIN/);
    expect(screen.getByRole('button', { name: /Approve & Send/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Reject/i })).toBeInTheDocument();

    // No chat transmission is requested before the operator decides.
    const chatCallsBeforeDecision = fetchSpy.mock.calls.filter(([url]) =>
      String(url).endsWith('/chat')
    );
    expect(chatCallsBeforeDecision).toHaveLength(0);

    await user.click(screen.getByRole('button', { name: /Reject/i }));
    await waitFor(() => {
      expect(screen.getByText(/Local analysis only response\./)).toBeInTheDocument();
    });
    expect(
      screen.queryByRole('region', { name: /Cloud evidence preview and consent/i })
    ).not.toBeInTheDocument();
  });
});
