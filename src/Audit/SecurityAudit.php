<?php

namespace Drupal\nextguard\Audit;

use Drupal\nextguard\Audit\Check\ConfigurationCheck;
use Drupal\nextguard\Audit\Check\FilesystemCheck;
use Drupal\nextguard\Audit\Check\UpdatesCheck;
use Drupal\nextguard\Audit\Check\PermissionsCheck;
use Drupal\nextguard\Audit\Check\UsersCheck;

/**
 * Auditoría interna del sitio.
 *
 * ## Por qué existe
 *
 * Un escaneo desde afuera puede decir que Webform está instalado, pero **no qué
 * versión** — y sin versión no se puede afirmar un CVE. Adentro sí se ve, y se
 * ve además todo lo que nunca sale por HTTP: qué permisos tiene el rol anónimo,
 * qué cuentas de administración nadie usa hace un año, si `settings.php` es
 * escribible. Eso es lo que el módulo aporta y ningún crawler puede.
 *
 * ## Tres reglas de este archivo
 *
 * 1. **Nunca tumba el sync.** Cada chequeo corre aislado; si uno falla, se
 *    registra y se sigue. El inventario de módulos —lo que ya funciona hoy—
 *    tiene que llegar aunque la auditoría entera reviente.
 * 2. **Nunca manda datos personales.** Ni nombres de usuario, ni correos, ni
 *    hashes, ni contenido de archivos. Cuando hay que señalar una cuenta va el
 *    uid y el nombre enmascarado. Ver `Finding`.
 * 3. **Tiene techo de tiempo.** Corre dentro del cron del cliente, y un cron
 *    que se cuelga por nuestra culpa es un incidente en su sitio, no en el
 *    nuestro.
 */
final class SecurityAudit {

  /**
   * Segundos tras los cuales se corta y se manda lo que haya.
   *
   * Un informe parcial marcado como parcial es honesto; un cron colgado no.
   */
  private const TIME_BUDGET = 25;

  /** Tope de hallazgos por sync. Más que esto no se lee, y engorda el payload. */
  private const MAX_FINDINGS = 200;

  /**
   * Corre la auditoría completa.
   *
   * @return array{findings: array<int, array<string, mixed>>, meta: array<string, mixed>}
   */
  public function run(): array {
    $started = microtime(TRUE);
    $findings = [];
    $failed = [];
    $ran = [];

    $checks = [
      'permissions'   => static fn () => (new PermissionsCheck())->run(),
      'users'         => static fn () => (new UsersCheck())->run(),
      'configuration' => static fn () => (new ConfigurationCheck())->run(),
      'filesystem'    => static fn () => (new FilesystemCheck())->run(),
      'updates'       => static fn () => (new UpdatesCheck())->run(),
    ];

    foreach ($checks as $name => $check) {
      if ((microtime(TRUE) - $started) > self::TIME_BUDGET) {
        $failed[] = $name . ':timeout';
        continue;
      }
      try {
        foreach ($check() as $finding) {
          if ($finding instanceof Finding) {
            $findings[] = $finding;
          }
        }
        $ran[] = $name;
      }
      catch (\Throwable $e) {
        // Un chequeo roto no puede llevarse puesto el resto ni el inventario.
        $failed[] = $name;
        \Drupal::logger('nextguard')->warning(
          'Chequeo de auditoría "@check" falló: @message',
          ['@check' => $name, '@message' => $e->getMessage()],
        );
      }
    }

    // Lo más grave primero: si hay que recortar, se recorta lo que menos importa.
    usort($findings, static function (Finding $a, Finding $b): int {
      $rank = [
        Finding::CRITICAL => 0,
        Finding::HIGH => 1,
        Finding::MEDIUM => 2,
        Finding::LOW => 3,
        Finding::INFO => 4,
      ];
      return ($rank[$a->severity] ?? 9) <=> ($rank[$b->severity] ?? 9);
    });

    $truncated = count($findings) > self::MAX_FINDINGS;
    if ($truncated) {
      $findings = array_slice($findings, 0, self::MAX_FINDINGS);
    }

    $counts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];
    foreach ($findings as $f) {
      $key = strtolower($f->severity);
      if (isset($counts[$key])) {
        $counts[$key]++;
      }
    }

    return [
      'findings' => array_map(static fn (Finding $f) => $f->toArray(), $findings),
      'meta' => [
        'version'     => '1.3.0',
        'ran'         => $ran,
        // Se declara qué falló, y no se calla: un informe al que le faltó el
        // chequeo de permisos pero se presenta completo miente por omisión.
        'failed'      => $failed,
        'partial'     => !empty($failed) || $truncated,
        'truncated'   => $truncated,
        'counts'      => $counts,
        'durationMs'  => (int) round((microtime(TRUE) - $started) * 1000),
      ],
    ];
  }

}
