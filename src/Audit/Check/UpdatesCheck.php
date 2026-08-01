<?php

namespace Drupal\nextguard\Audit\Check;

use Drupal\nextguard\Audit\Finding;

/**
 * Actualizaciones pendientes de core y módulos contrib.
 *
 * Es la paridad con el módulo de WordPress, que reporta core/plugins
 * desactualizados. Un escaneo de superficie a veces infiere la versión del core
 * desde afuera, pero **nunca** ve la versión exacta de cada módulo contrib —
 * eso sólo se sabe desde adentro, y es justo donde viven la mayoría de los
 * avisos SA-CONTRIB.
 *
 * La diferencia con lo que ya mira `ConfigurationCheck` (si el módulo update
 * está instalado y si notifica): esto mira el RESULTADO — qué hay realmente
 * desactualizado, y si lo desactualizado tiene un aviso de seguridad.
 *
 * Se apoya en el módulo `update` del core. Si no está, no hay datos que leer
 * (ConfigurationCheck ya reporta esa ausencia como hallazgo propio) y este
 * check no emite nada — no duplica el aviso.
 */
final class UpdatesCheck {

  /**
   * @return array<int, Finding>
   */
  public function run(): array {
    $findings = [];

    try {
      if (!\Drupal::moduleHandler()->moduleExists('update')) {
        // Sin el módulo update no hay datos. ConfigurationCheck ya lo reporta.
        return $findings;
      }

      // Cargar la API procedural del módulo update.
      $module_handler = \Drupal::moduleHandler();
      $module_handler->loadInclude('update', 'inc', 'update.compare');

      $available = update_get_available(FALSE);
      if (empty($available)) {
        // Todavía no se recolectaron datos de releases (cron no corrió el fetch).
        // No es un hallazgo: la ausencia de datos no prueba que esté al día.
        return $findings;
      }

      $projects = update_calculate_project_data($available);

      $insecure = [];
      $outdated = [];
      foreach ($projects as $name => $project) {
        $status = $project['status'] ?? NULL;
        $label = $project['title'] ?? $name;
        $current = $project['existing_version'] ?? '?';
        $recommended = $project['recommended'] ?? ($project['latest_version'] ?? '?');

        // UPDATE_NOT_SECURE=1, UPDATE_REVOKED=2, UPDATE_NOT_SUPPORTED=3 → grave.
        if (in_array($status, [1, 2, 3], TRUE)) {
          $insecure[] = ['name' => $label, 'from' => $current, 'to' => $recommended];
        }
        // UPDATE_NOT_CURRENT=4 → hay versión nueva, sin aviso de seguridad.
        elseif ($status === 4) {
          $outdated[] = ['name' => $label, 'from' => $current, 'to' => $recommended];
        }
      }

      if (!empty($insecure)) {
        $isCore = array_filter($insecure, static fn ($p) => stripos($p['name'], 'drupal core') !== FALSE);
        $findings[] = new Finding(
          id: 'updates.insecure',
          severity: Finding::CRITICAL,
          title: sprintf(
            '%d componente(s) con actualización de SEGURIDAD pendiente%s',
            count($insecure),
            $isCore ? ' (incluido el core)' : '',
          ),
          detail: 'Hay avisos de seguridad publicados (SA-CORE / SA-CONTRIB) para versiones instaladas en este sitio. Un aviso de Drupal sale con el detalle de la vulnerabilidad ya público: cada hora sin actualizar es tiempo regalado a quien lo lea.',
          remediation: 'Actualizá ya los componentes con aviso de seguridad. Empezá por el core si está en la lista.',
          context: ['components' => array_slice($insecure, 0, 25), 'total' => count($insecure)],
        );
      }

      if (!empty($outdated)) {
        $findings[] = new Finding(
          id: 'updates.outdated',
          severity: Finding::MEDIUM,
          title: sprintf('%d componente(s) desactualizado(s) (sin aviso de seguridad)', count($outdated)),
          detail: 'Estas versiones tienen una más nueva disponible pero sin aviso de seguridad conocido. Mantenerlas al día reduce la deuda y evita que un aviso futuro te encuentre varias versiones atrás.',
          remediation: 'Programá las actualizaciones de módulos contrib y del core en tu ciclo de mantenimiento.',
          context: ['components' => array_slice($outdated, 0, 25), 'total' => count($outdated)],
        );
      }
    }
    catch (\Throwable $e) {
      // Aditivo: si la API de update cambia o falla, no rompe el resto de la
      // auditoría. La ausencia de este hallazgo no afirma que esté al día.
    }

    return $findings;
  }

}
