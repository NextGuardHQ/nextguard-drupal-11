<?php

namespace Drupal\nextguard\Commands;

use Drush\Commands\DrushCommands;
use Drush\Attributes as CLI;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\State\StateInterface;
use GuzzleHttp\ClientInterface;

/**
 * NextGuard Drush commands.
 *
 * drush nextguard:status          Show connection status
 * drush nextguard:connect KEY     Full Device Auth Flow (auto-poll)
 * drush nextguard:sync            Force a manual sync
 * drush nextguard:disconnect      Remove all credentials
 */
class NextGuardCommands extends DrushCommands {

  public function __construct(
    private readonly ConfigFactoryInterface $configFactory,
    private readonly StateInterface $state,
    private readonly ClientInterface $httpClient,
  ) {
    parent::__construct();
  }

  #[CLI\Command(name: 'nextguard:status', aliases: ['ng-status'])]
  #[CLI\Usage(name: 'drush nextguard:status', description: 'Show NextGuard connection status')]
  public function status(): void {
    $c  = $this->configFactory->get('nextguard.settings');
    $tk = $c->get('token') ?? '';
    $pi = $c->get('project_id') ?? '';
    $pn = $c->get('project_name') ?? '';
    $ak = $c->get('api_key') ?? '';
    $ls = $this->state->get('nextguard.last_sync', 0);

    $this->io()->title('NextGuard Status');

    if (!empty($tk) && !empty($pi)) {
      $this->io()->success('Connected (Device Auth)');
      $this->io()->table([], [
        ['Project', $pn ?: $pi],
        ['Project ID', $pi],
        ['Token', substr($tk, 0, 20) . '...'],
        ['Last sync', $ls ? date('Y-m-d H:i:s', $ls) : 'never'],
      ]);
    } elseif (!empty($ak) && !empty($pi)) {
      $this->io()->warning('Legacy config. Run: drush nextguard:connect <api_key>');
    } else {
      $this->io()->warning('Not connected. Run: drush nextguard:connect <api_key>');
    }
  }

  #[CLI\Command(name: 'nextguard:connect', aliases: ['ng-connect'])]
  #[CLI\Argument(name: 'apiKey', description: 'Your NextGuard API key (vs_pk_...)')]
  #[CLI\Option(name: 'timeout', description: 'Seconds to wait for authorization (default 900)')]
  #[CLI\Usage(name: 'drush nextguard:connect vs_pk_xxxx', description: 'Connect via Device Auth Flow')]
  public function connect(string $apiKey, array $options = ['timeout' => 900]): void {
    if (empty($apiKey) || !str_starts_with($apiKey, 'vs_pk_')) {
      $this->io()->error('API key must start with vs_pk_'); return;
    }

    $this->io()->title('NextGuard — Device Authorization Flow');
    $this->io()->writeln('Requesting activation code...');

    try {
      $r    = $this->httpClient->post(_nextguard_api_base() . '/api/v1/auth/activate', [
        'headers' => ['Content-Type' => 'application/json', 'X-API-Key' => $apiKey],
        'body'    => '{}',
        'timeout' => 15,
      ]);
      $data = json_decode((string) $r->getBody(), true);
    } catch (\Exception $e) {
      $this->io()->error('Failed to request code: ' . $e->getMessage()); return;
    }

    $code = $data['code'] ?? '';
    $exp  = $data['expiresIn'] ?? 900;
    if (empty($code)) {
      $this->io()->error('No code returned. Check your API key.'); return;
    }

    $this->configFactory->getEditable('nextguard.settings')->set('api_key', $apiKey)->save();
    $this->state->set('nextguard.activation_code', $code);
    $this->state->set('nextguard.activation_expires', time() + $exp);

    $this->io()->newLine();
    $this->io()->writeln('  Go to https://nextguardhq.com/account -> Connected Devices');
    $this->io()->writeln(sprintf('  Enter code: %s  (expires in %d min)', $code, ceil($exp / 60)));
    $this->io()->newLine();

    $deadline = time() + (int) $options['timeout'];
    $sp = ['|', '/', '-', '\\'];
    $i  = 0;

    while (time() < $deadline) {
      echo "\r  " . $sp[$i % 4] . ' Waiting for authorization...  '; flush();

      try {
        $r2   = $this->httpClient->get(_nextguard_api_base() . '/api/v1/auth/activate', [
          'query' => ['code' => $code], 'timeout' => 10,
        ]);
        $d2   = json_decode((string) $r2->getBody(), true);
        $stat = $d2['status'] ?? 'unknown';
      } catch (\Exception $e) {
        $stat = 'error';
      }

      if ($stat === 'authorized') {
        echo "\r" . str_repeat(' ', 50) . "\n";
        $this->configFactory->getEditable('nextguard.settings')
          ->set('token',        $d2['token']       ?? '')
          ->set('project_id',   $d2['projectId']   ?? '')
          ->set('project_name', $d2['projectName'] ?? '')->save();
        $this->state->delete('nextguard.activation_code');
        $this->state->delete('nextguard.activation_expires');
        $this->io()->success(sprintf('Connected! Project: %s', $d2['projectName'] ?? $d2['projectId'] ?? ''));
        return;
      }

      if ($stat === 'expired') {
        echo "\r" . str_repeat(' ', 50) . "\n";
        $this->io()->error('Code expired. Run the command again.'); return;
      }

      sleep(3); $i++;
    }

    echo "\r" . str_repeat(' ', 50) . "\n";
    $this->io()->error('Timeout. Run the command again and authorize within 15 minutes.');
  }

  #[CLI\Command(name: 'nextguard:sync', aliases: ['ng-sync'])]
  #[CLI\Usage(name: 'drush nextguard:sync', description: 'Force a manual sync to NextGuard')]
  public function sync(): void {
    $c   = $this->configFactory->get('nextguard.settings');
    $tk  = $c->get('token') ?? '';
    $ak  = $c->get('api_key') ?? '';
    $pi  = $c->get('project_id') ?? '';
    $key = !empty($tk) ? $tk : $ak;

    if (empty($key) || empty($pi)) {
      $this->io()->error('Not connected. Run: drush nextguard:connect <api_key>'); return;
    }

    $this->io()->writeln('Syncing to NextGuard...');
    _nextguard_do_sync($key, $pi);
    $last = $this->state->get('nextguard.last_sync', 0);
    if ($last >= time() - 5) {
      $this->io()->success('Sync complete.');
    } else {
      $this->io()->warning('Sync may have failed. Check: drush watchdog:show --type=nextguard');
    }
  }

  #[CLI\Command(name: 'nextguard:disconnect', aliases: ['ng-disconnect'])]
  #[CLI\Usage(name: 'drush nextguard:disconnect', description: 'Remove all NextGuard credentials')]
  public function disconnect(): void {
    if (!$this->io()->confirm('Remove all NextGuard credentials from this site?')) return;
    $this->configFactory->getEditable('nextguard.settings')
      ->set('api_key', '')->set('token', '')->set('project_id', '')->set('project_name', '')->save();
    $this->state->delete('nextguard.activation_code');
    $this->state->delete('nextguard.activation_expires');
    $this->state->delete('nextguard.last_sync');
    $this->io()->success('Disconnected. All credentials cleared.');
  }

  /**
   * Corre la auditoría interna y la imprime, SIN mandar nada.
   *
   * Existe para que el administrador pueda ver exactamente qué se enviaría
   * antes de conectar el sitio. Pedirle confianza a ciegas sobre un módulo que
   * lee permisos y cuentas sería mucho pedir.
   */
  #[CLI\Command(name: 'nextguard:audit', aliases: ['ng-audit'])]
  #[CLI\Usage(name: 'drush nextguard:audit', description: 'Run the internal security audit locally and print it (nothing is sent)')]
  #[CLI\Option(name: 'json', description: 'Print the raw payload that would be sent')]
  public function audit(array $options = ['json' => FALSE]): void {
    $result = (new \Drupal\nextguard\Audit\SecurityAudit())->run();

    if (!empty($options['json'])) {
      $this->io()->writeln(json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
      return;
    }

    $meta = $result['meta'];
    $c = $meta['counts'];
    $this->io()->title('NextGuard — auditoría interna');
    $this->io()->writeln(sprintf(
      'Críticos %d · Altos %d · Medios %d · Bajos %d · Informativos %d   (%d ms)',
      $c['critical'], $c['high'], $c['medium'], $c['low'], $c['info'], $meta['durationMs'],
    ));

    if (!empty($meta['failed'])) {
      // Se dice qué faltó. Un informe con un chequeo caído que se presenta
      // completo miente por omisión.
      $this->io()->warning('Chequeos que no pudieron correr: ' . implode(', ', $meta['failed']));
    }
    if (!empty($meta['truncated'])) {
      $this->io()->warning('Se recortó la lista: hay más hallazgos de los que entran en un envío.');
    }

    $rows = [];
    foreach ($result['findings'] as $f) {
      $rows[] = [$f['severity'], $f['id'], $f['title']];
    }
    if (empty($rows)) {
      $this->io()->success('Sin hallazgos.');
      return;
    }
    $this->io()->table(['Severidad', 'Chequeo', 'Hallazgo'], $rows);
    $this->io()->writeln('Detalle completo: drush nextguard:audit --json');
  }

}
