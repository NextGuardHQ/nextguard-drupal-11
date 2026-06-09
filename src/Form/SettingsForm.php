<?php

namespace Drupal\nextguard\Form;

use Drupal\Core\Form\FormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Render\Markup;
use Drupal\Component\Utility\Html;

/**
 * NextGuard settings + scan page.
 *
 * Mirrors the WordPress plugin admin: connect with an API key (anonymous free
 * key → instant scan; account key → Device Authorization Flow), then show the
 * detected vulnerabilities as a table plus a live "create an account" plans
 * panel loaded from the dashboard.
 */
class SettingsForm extends FormBase {

  /**
   * {@inheritdoc}
   */
  public function getFormId() {
    return 'nextguard_settings_form';
  }

  /**
   * {@inheritdoc}
   */
  public function buildForm(array $form, FormStateInterface $form_state) {
    $config       = \Drupal::config('nextguard.settings');
    $state        = \Drupal::state();
    $api_key      = $config->get('api_key') ?? '';
    $token        = $config->get('token') ?? '';
    $project_id   = $config->get('project_id') ?? '';
    $project_name = $config->get('project_name') ?? '';
    $is_anon      = !empty($api_key) && str_starts_with($api_key, 'vs_pk_anon_');
    $is_connected = !empty($token) && !empty($project_id);
    $base         = _nextguard_api_base();

    $form['#attached']['library'][] = 'core/drupal';
    // Explicitly load the AJAX runtime so the scan/verify/sync buttons bind and
    // replace the results region in place (don't rely on auto-attach alone).
    $form['#attached']['library'][] = 'core/drupal.ajax';

    // AJAX wrapper: scan / verify / sync replace this region in place, so the
    // results table updates without a full page reload.
    $form['#prefix'] = '<div id="nextguard-form-wrapper">';
    $form['#suffix'] = '</div>';

    // Render status/error messages inside the wrapper so they show up on AJAX
    // responses (and drain the queue so stale messages don't linger).
    $form['messages'] = [
      '#type'   => 'status_messages',
      '#weight' => -100,
    ];

    $form['intro'] = [
      '#markup' => '<p>' . $this->t('Automatically syncs your installed modules and themes to <a href=":u" target="_blank">NextGuard</a> for continuous CVE monitoring.', [':u' => $base]) . '</p>',
    ];

    // Anonymous free-scan banner.
    if ($is_anon) {
      $form['anon_banner'] = [
        '#markup' => '<div class="messages messages--status" style="margin:12px 0;"><strong>' .
          $this->t('Free scan active — no account needed') . '</strong><br>' .
          $this->t('You are running a free, anonymous scan. Register a free NextGuard account to unlock the full list and get continuous monitoring with email alerts.') .
          '</div>',
      ];
    }

    // Connected status.
    if ($is_connected) {
      $form['status'] = [
        '#markup' => '<div class="messages messages--status" style="margin:12px 0;">' .
          $this->t('Connected. Project: <strong>@name</strong> (@id)', ['@name' => $project_name ?: $project_id, '@id' => $project_id]) .
          '</div>',
      ];
    }

    // ── Connect & scan ──
    $form['connect'] = [
      '#type'  => 'fieldset',
      '#title' => $is_connected ? $this->t('Connect a different project') : $this->t('Connect & scan'),
    ];
    $form['connect']['help'] = [
      '#markup' => '<p>' . $this->t('Paste an API key to scan this site. <strong>No paid plan required.</strong>') . '</p>' .
        '<ul style="list-style:disc;margin:6px 0 10px 20px;">' .
        '<li>' . $this->t('<strong>Free, no account:</strong> open <a href=":u" target="_blank">nextguardhq.com → Free scan</a>, run the free CMS scan and copy the key — it works for a few scans, no sign-up.', [':u' => $base . '/#scan']) . '</li>' .
        '<li>' . $this->t('<strong>With a NextGuard account:</strong> paste your key from <a href=":u" target="_blank">Account → API Keys</a> to link this site to a project for continuous monitoring.', [':u' => $base . '/account']) . '</li>' .
        '</ul>',
    ];
    $form['connect']['api_key'] = [
      '#type'        => 'textfield',
      '#title'       => $this->t('API Key'),
      '#default_value' => '',
      '#placeholder' => 'vs_pk_...',
      '#description' => $this->t('Free keys start with vs_pk_anon_ (temporary, a few scans). Account keys start with vs_pk_.'),
    ];
    $form['connect']['actions']['#type'] = 'actions';
    $form['connect']['actions']['scan'] = [
      '#type'   => 'submit',
      '#value'  => $this->t('Connect & scan'),
      '#submit' => ['::connectScan'],
      '#limit_validation_errors' => [],
      '#ajax'   => [
        'callback' => '::ajaxRefresh',
        'wrapper'  => 'nextguard-form-wrapper',
        'progress' => ['type' => 'throbber', 'message' => $this->t('Scanning your site…')],
      ],
    ];

    // Pending device-auth code (account keys).
    $pending_code = $state->get('nextguard.activation_code', '');
    $pending_exp  = $state->get('nextguard.activation_expires', 0);
    if (!empty($pending_code) && time() < $pending_exp) {
      $mins = (int) ceil(($pending_exp - time()) / 60);
      $form['connect']['code'] = [
        '#markup' => '<div class="messages messages--warning">' .
          $this->t('Go to <a href=":u" target="_blank">nextguardhq.com/account → Connected Devices</a> and enter this code:', [':u' => $base . '/account']) .
          ' <strong style="font-size:1.4em;letter-spacing:3px">' . Html::escape($pending_code) . '</strong> ' .
          $this->t('(expires in @min min)', ['@min' => $mins]) . '</div>',
      ];
      $form['connect']['actions']['poll'] = [
        '#type'   => 'submit',
        '#value'  => $this->t("I've authorized it — verify"),
        '#submit' => ['::pollStatus'],
        '#limit_validation_errors' => [],
        '#ajax'   => [
          'callback' => '::ajaxRefresh',
          'wrapper'  => 'nextguard-form-wrapper',
          'progress' => ['type' => 'throbber', 'message' => $this->t('Verifying…')],
        ],
      ];
    }

    // ── Results (teaser) + plans panel ──
    $preview = $state->get('nextguard.last_preview');
    if (is_array($preview) && !empty($preview['available']) && !empty($preview['summary']) && (int) $preview['summary']['total'] > 0) {
      $form['results'] = [
        '#markup' => Markup::create($this->buildResultsMarkup($preview, $state)),
      ];
    }
    elseif (is_array($preview) && !empty($preview['available'])) {
      $form['results'] = [
        '#markup' => '<div class="messages messages--status">' . $this->t('No known vulnerabilities found on your site.') . '</div>',
      ];
    }

    // ── Manual sync ──
    if ($is_connected) {
      $last_sync = $state->get('nextguard.last_sync', 0);
      $form['sync'] = [
        '#type'  => 'fieldset',
        '#title' => $this->t('Manual sync'),
      ];
      if ($last_sync) {
        $form['sync']['last'] = ['#markup' => '<p>' . $this->t('Last sync: <strong>@d</strong>', ['@d' => date('Y-m-d H:i:s', $last_sync)]) . '</p>'];
      }
      $form['sync']['actions']['#type'] = 'actions';
      $form['sync']['actions']['now'] = [
        '#type'   => 'submit',
        '#value'  => $this->t('Sync now'),
        '#submit' => ['::syncNow'],
        '#limit_validation_errors' => [],
        '#ajax'   => [
          'callback' => '::ajaxRefresh',
          'wrapper'  => 'nextguard-form-wrapper',
          'progress' => ['type' => 'throbber', 'message' => $this->t('Syncing…')],
        ],
      ];
    }

    return $form;
  }

  /**
   * Builds the vulnerability table + register CTA + live plans panel as HTML.
   */
  private function buildResultsMarkup(array $preview, $state): string {
    $s            = $preview['summary'];
    $register_url = $state->get('nextguard.register_url', 'https://nextguardhq.com/register');
    $syncs_left   = $state->get('nextguard.syncs_remaining');
    $scan_date    = $state->get('nextguard.last_scan');
    $sevColors    = ['CRITICAL' => '#dc2626', 'HIGH' => '#ea580c', 'MEDIUM' => '#ca8a04', 'LOW' => '#65a30d'];

    $h = '<hr><h2>' . $this->t('Vulnerabilities detected on your site') . '</h2>';
    $h .= '<div style="display:flex;gap:24px;flex-wrap:wrap;align-items:flex-start;">';

    // Left: results.
    $h .= '<div style="flex:1 1 520px;min-width:300px;">';
    $h .= '<p style="font-size:20px;font-weight:700;color:#dc2626;margin:0 0 4px;">' .
      $this->t('@n vulnerabilities found', ['@n' => (int) $s['total']]) . '</p>';
    if ($scan_date) {
      $h .= '<p style="margin:0 0 8px;color:#6b7280;font-size:12px;">&#128337; ' .
        $this->t('Last scan: @d', ['@d' => Html::escape($scan_date)]) . '</p>';
    }
    $h .= '<p style="margin:0 0 12px;font-family:monospace;font-size:13px;">' .
      '<span style="color:#dc2626;">' . (int) $s['critical'] . ' CRITICAL</span> &middot; ' .
      '<span style="color:#ea580c;">' . (int) $s['high'] . ' HIGH</span> &middot; ' .
      '<span style="color:#ca8a04;">' . (int) $s['medium'] . ' MEDIUM</span> &middot; ' .
      '<span style="color:#65a30d;">' . (int) ($s['low'] ?? 0) . ' LOW</span></p>';

    $h .= '<table style="width:100%;border-collapse:collapse;"><thead><tr>' .
      '<th>' . $this->t('Severity') . '</th><th>' . $this->t('Component') . '</th><th>' . $this->t('Installed') . '</th><th>' . $this->t('Vulnerability') . '</th><th>' . $this->t('Fixed in') . '</th>' .
      '</tr></thead><tbody>';
    foreach (($preview['shown'] ?? []) as $v) {
      $sev = strtoupper($v['severity'] ?? '—');
      $col = $sevColors[$sev] ?? '#65a30d';
      $h .= '<tr>' .
        '<td><strong style="font-size:11px;color:' . $col . ';">' . Html::escape($sev) . '</strong></td>' .
        '<td><strong>' . Html::escape($v['componentName'] ?? $v['component'] ?? '—') . '</strong></td>' .
        '<td><code>' . Html::escape($v['installedVersion'] ?? '—') . '</code></td>' .
        '<td>' . Html::escape($v['title'] ?? ($v['cveId'] ?? '—')) . '</td>' .
        '<td>' . Html::escape($v['fixedIn'] ?? '—') . '</td></tr>';
    }
    $hidden = (int) ($preview['hidden'] ?? 0);
    for ($i = 0; $i < min(3, $hidden); $i++) {
      $h .= '<tr style="filter:blur(3px);user-select:none;"><td><strong style="font-size:11px;color:#dc2626;">HIGH</strong></td>' .
        '<td>&#9608;&#9608;&#9608;&#9608;&#9608;&#9608;</td><td>&#9608;.&#9608;.&#9608;</td><td>&#9608;&#9608;&#9608;&#9608; &#9608;&#9608;&#9608; &#9608;&#9608;&#9608;&#9608;&#9608;</td><td>&#9608;.&#9608;.&#9608;</td></tr>';
    }
    $h .= '</tbody></table>';
    if ($hidden > 0) {
      $h .= '<p style="font-weight:600;color:#b45309;margin:12px 0 0;">' .
        $this->t('+@n more vulnerabilities hidden — register free to see the full report.', ['@n' => $hidden]) . '</p>';
    }
    $h .= '<p style="margin:14px 0 0;"><a href="' . Html::escape($register_url) . '" target="_blank" class="button button--primary">' .
      $this->t('Register free for the full report + continuous monitoring') . '</a></p>';
    if ($syncs_left !== NULL && $syncs_left !== '') {
      $h .= '<p style="margin:10px 0 0;color:#6b7280;font-size:12px;">&#9432; ' .
        $this->t('This free key has @n scan(s) left and expires in 2 hours. When it runs out, generate a new free key on the home page or register for unlimited continuous monitoring.', ['@n' => (int) $syncs_left]) . '</p>';
    }
    $h .= '</div>';

    // Right: plans panel.
    $h .= '<div style="flex:0 0 320px;min-width:280px;background:#0f172a;border-radius:8px;padding:18px;color:#e2e8f0;">';
    $h .= '<h3 style="margin:0 0 6px;color:#fff;font-size:16px;">' . $this->t('Why connect a NextGuard account?') . '</h3>';
    $h .= '<p style="margin:0 0 14px;color:#94a3b8;font-size:12.5px;line-height:1.6;">' .
      $this->t('This free scan only shows a teaser and the key expires in 2 hours. With an account this site becomes a monitored project: the full report, automatic re-scans, and email alerts whenever a new CVE hits your modules or themes.') . '</p>';
    foreach (_nextguard_fetch_plans() as $p) {
      $hot   = !empty($p['highlighted']);
      $price = ($p['priceDisplay'] ?? ($p['price'] ?? '')) . ($p['period'] ?? '');
      $h .= '<div style="border:1px solid ' . ($hot ? '#0ea5e9' : '#1e293b') . ';border-radius:6px;padding:12px;margin:0 0 10px;background:#111827;">';
      $h .= '<div style="display:flex;justify-content:space-between;align-items:baseline;margin:0 0 8px;">' .
        '<strong style="font-size:14px;color:#fff;">' . Html::escape($p['name'] ?? '') . '</strong>' .
        '<span style="font-size:13px;color:#38bdf8;font-weight:700;">' . Html::escape($price) . '</span></div>';
      $h .= '<ul style="list-style:none;margin:0 0 10px;padding:0;font-size:12px;color:#cbd5e1;line-height:1.5;">';
      foreach (($p['features'] ?? []) as $f) {
        $h .= '<li style="margin:0 0 4px;"><span style="color:#22c55e;">&#10003;</span> ' . Html::escape($f) . '</li>';
      }
      $h .= '</ul>';
      $h .= '<a href="' . Html::escape($p['href'] ?? '#') . '" target="_blank" class="button' . ($hot ? ' button--primary' : '') . '" style="display:block;text-align:center;">' .
        Html::escape($p['cta'] ?? '') . '</a>';
      $h .= '</div>';
    }
    $h .= '</div>';

    $h .= '</div>';
    return $h;
  }

  /**
   * AJAX callback: the #submit handler already ran and called setRebuild(), so
   * the form is rebuilt with fresh state (banner, results, messages). Returning
   * it replaces #nextguard-form-wrapper in place — no full page reload.
   */
  public function ajaxRefresh(array &$form, FormStateInterface $form_state) {
    return $form;
  }

  /**
   * Submit: "Connect & scan" — anon key scans instantly, account key starts device auth.
   */
  public function connectScan(array &$form, FormStateInterface $form_state) {
    $key = trim($form_state->getValue('api_key') ?? '');
    if (empty($key) || !str_starts_with($key, 'vs_pk_')) {
      $this->messenger()->addError($this->t('Invalid API key. Keys must start with vs_pk_'));
      $form_state->setRebuild();
      return;
    }
    if (str_starts_with($key, 'vs_pk_anon_')) {
      $data = _nextguard_anon_scan($key);
      if ($data !== NULL) {
        $this->messenger()->addStatus($this->t('Free scan complete — see the results below.'));
      }
      else {
        $this->messenger()->addError($this->t('Scan failed. Check your key and try again.'));
      }
    }
    else {
      $result = nextguard_request_activation_code($key);
      if ($result) {
        $this->messenger()->addStatus($this->t('Activation code generated — enter it in your NextGuard account, then click "verify".'));
      }
      else {
        $this->messenger()->addError($this->t('Failed to get activation code. Check your API key.'));
      }
    }
    $form_state->setRebuild();
  }

  /**
   * Submit: poll device-auth status.
   */
  public function pollStatus(array &$form, FormStateInterface $form_state) {
    $result = nextguard_poll_activation_status();
    $status = $result['status'] ?? 'unknown';
    if ($status === 'authorized') {
      $this->messenger()->addStatus($this->t('Connected! Project: @n', ['@n' => $result['projectName'] ?? $result['projectId'] ?? '']));
    }
    elseif ($status === 'pending') {
      $this->messenger()->addWarning($this->t('Not yet authorized. Enter the code in the dashboard, then click again.'));
    }
    elseif ($status === 'expired') {
      $this->messenger()->addError($this->t('Code expired. Request a new one.'));
    }
    else {
      $this->messenger()->addError($this->t('Authorization failed. Try again.'));
    }
    $form_state->setRebuild();
  }

  /**
   * Submit: manual sync.
   */
  public function syncNow(array &$form, FormStateInterface $form_state) {
    $key = _nextguard_effective_key();
    $pid = \Drupal::config('nextguard.settings')->get('project_id') ?? '';
    if (empty($key) || empty($pid)) {
      $this->messenger()->addError($this->t('Not connected.'));
    }
    else {
      _nextguard_do_sync($key, $pid);
      $this->messenger()->addStatus($this->t('Sync triggered — check your NextGuard dashboard in a few seconds.'));
    }
    $form_state->setRebuild();
  }

  /**
   * {@inheritdoc}
   */
  public function submitForm(array &$form, FormStateInterface $form_state) {
    // All actions use dedicated #submit callbacks; nothing to do here.
  }

}
