import { expect, test, type Page } from '@playwright/test';

async function setupMockApi(page: Page, options?: { authenticated?: boolean }) {
  const authenticated = options?.authenticated ?? true;

  if (authenticated) {
    await page.addInitScript(() => {
      localStorage.setItem('netscope_access_token', 'playwright-mock-jwt');
    });
  }

  await page.route('http://127.0.0.1:8000/**', async (route) => {
    const url = route.request().url();
    const method = route.request().method();

    if (url.endsWith('/')) {
      return route.fulfill({
        json: { status: 'online', platform: 'Netscope AI', version: '2.0.0' },
      });
    }
    if (url.includes('/auth/me')) {
      if (!authenticated) {
        return route.fulfill({ status: 401, json: { detail: 'Unauthorized' } });
      }
      return route.fulfill({
        json: {
          id: 1,
          email: 'investigator@netscope.local',
          is_active: true,
          is_admin: true,
          created_at: '2026-01-01T00:00:00Z',
        },
      });
    }
    if (url.includes('/scan/history')) {
      return route.fulfill({
        json: [
          {
            id: 'scan-e2e-001',
            target: '127.0.0.1',
            target_type: 'ip',
            status: 'completed',
            created_at: '2026-12-20T10:00:00Z',
            completed_at: '2026-12-20T10:00:02Z',
            open_ports_count: 1,
          },
        ],
      });
    }
    if (url.includes('/scan/scan-e2e-001')) {
      return route.fulfill({
        json: {
          id: 'scan-e2e-001',
          target: '127.0.0.1',
          target_type: 'ip',
          status: 'completed',
          created_at: '2026-12-20T10:00:00Z',
          results: [
            {
              id: 11,
              ip_address: '127.0.0.1',
              port: 8000,
              protocol: 'tcp',
              state: 'open',
              service: 'http-alt',
              banner: 'uvicorn',
              scanned_at: '2026-12-20T10:00:02Z',
            },
          ],
        },
      });
    }
    if (url.includes('/captures/status')) {
      return route.fulfill({
        json: {
          tshark_available: true,
          tshark_version: 'TShark 4.4',
          active_engine: 'tshark',
          sample_available: true,
          sample_filename: 'sample_capture.pcap',
          max_file_size_mb: 100,
        },
      });
    }
    if (url.includes('/captures/interfaces')) {
      return route.fulfill({
        json: [{ id: '1', device: '\\Device\\NPF_Loopback', name: 'Loopback', is_loopback: true }],
      });
    }
    if (url.includes('/captures/live/status')) {
      return route.fulfill({
        json: { active: false, packets_captured: 0, bytes_captured: 0, duration_seconds: 0 },
      });
    }
    if (url.includes('/captures/cap-e2e/packets')) {
      return route.fulfill({
        json: {
          capture_id: 'cap-e2e',
          total_packets: 1,
          filtered_total: 1,
          page: 1,
          page_size: 25,
          total_pages: 1,
          packets: [
            {
              id: 201,
              frame_number: 1,
              timestamp: 0.002,
              protocol: 'TCP',
              source_ip: '127.0.0.1',
              source_port: 50001,
              dest_ip: '127.0.0.1',
              dest_port: 8000,
              length: 74,
              tcp_flags: 'SYN',
              info: '50001 -> 8000 [SYN]',
            },
          ],
        },
      });
    }
    if (url.includes('/captures/cap-e2e')) {
      return route.fulfill({
        json: {
          capture_id: 'cap-e2e',
          filename: 'e2e_trace.pcapng',
          file_size_bytes: 2048,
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
          tcp_stats: {
            total_packets: 1,
            syn_count: 1,
            syn_ack_count: 0,
            rst_count: 0,
            fin_count: 0,
            unique_dst_ports: [8000],
          },
          udp_stats: { total_packets: 0, unique_dst_ports: [] },
          dns_stats: { total_queries: 0, unique_domains: [], top_domains: [] },
          http_stats: { total_requests: 0, methods: {}, hosts: [], uris: [] },
          suspicious_activity: [],
          packets_preview: [],
        },
      });
    }
    if (url.includes('/captures') && method === 'GET') {
      return route.fulfill({
        json: [
          {
            capture_id: 'cap-e2e',
            filename: 'e2e_trace.pcapng',
            file_size_bytes: 2048,
            engine: 'tshark',
            total_packets: 1,
            total_bytes: 74,
            duration_seconds: 1.0,
            severity: 'LOW',
            findings_count: 0,
            created_at: '2026-12-20T10:00:00Z',
          },
        ],
      });
    }

    return route.fulfill({ status: 404, json: { detail: 'Not found' } });
  });
}

test('preserves visual design identity and navigates all views with zero console errors', async ({
  page,
}) => {
  const consoleErrors: string[] = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });

  await setupMockApi(page);
  await page.goto('/');

  // Verify core design identity tokens are intact
  const theme = await page.evaluate(() => {
    const styles = getComputedStyle(document.documentElement);
    return {
      accentRed: styles.getPropertyValue('--accent-red').trim(),
      sidebarBg: styles.getPropertyValue('--sidebar-bg').trim(),
    };
  });
  expect(theme.accentRed.toUpperCase()).toBe('#C8101E');
  expect(theme.sidebarBg.toUpperCase()).toBe('#101114');

  // Verify Dashboard renders backend data
  await expect(page.getByRole('heading', { name: 'Welcome back, Investigator' })).toBeVisible();
  await expect(page.getByText('127.0.0.1').first()).toBeVisible();

  // Clicking Inspect on a Dashboard scan row opens that exact scan in Network Monitor
  await page.getByRole('button', { name: 'Inspect' }).click();
  await expect(page.getByRole('heading', { name: 'Network Monitor' })).toBeVisible();
  await expect(page.getByText('Latest Scan: 127.0.0.1 (COMPLETED)')).toBeVisible();
  await expect(page.getByText('50001 -> 8000 [SYN]')).toBeVisible();

  // Select packet row -> shows inspection panel
  await page.getByText('50001 -> 8000 [SYN]').click();
  await expect(page.getByRole('heading', { name: 'Packet Inspection Details' })).toBeVisible();

  // Visit remaining pages
  await page.getByRole('button', { name: 'Upload Capture' }).click();
  await expect(page.getByRole('heading', { name: 'Upload Network Capture' })).toBeVisible();

  await page.getByRole('button', { name: 'Reports' }).click();
  await expect(page.getByRole('heading', { name: 'Security Reports' })).toBeVisible();
  await page.getByRole('button', { name: 'Generate Security Report' }).click();
  await expect(page.getByText(/On-Demand Investigation Audit/)).toBeVisible();

  await page.getByRole('button', { name: 'Settings' }).click();
  await expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible();

  await page.getByRole('button', { name: 'About' }).click();
  await expect(page.getByRole('heading', { name: 'About NETSCOPE AI' })).toBeVisible();

  expect(consoleErrors).toEqual([]);
});
