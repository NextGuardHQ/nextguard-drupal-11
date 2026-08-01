<?php

namespace Drupal\nextguard\Audit\Check;

use Drupal\nextguard\Audit\Finding;

/**
 * Configuración del sitio.
 *
 * Todo lo de acá es invisible desde afuera y decide si un error se convierte en
 * una filtración, si un formulario acepta HTML peligroso o si el sitio se entera
 * de que salió una actualización de seguridad.
 */
final class ConfigurationCheck {

  /** Módulos cuya sola presencia activa cambia la superficie de ataque. */
  private const RISKY_MODULES = [
    'php'            => [Finding::CRITICAL, 'Permite ejecutar PHP desde la interfaz: cualquiera que pueda editar contenido con ese formato ejecuta código en el servidor.'],
    'devel'          => [Finding::HIGH,     'Expone volcados de variables, consultas y a veces la posibilidad de ejecutar código. Es una herramienta de desarrollo.'],
    'devel_generate' => [Finding::MEDIUM,   'Genera contenido masivo; en producción sólo sirve para llenar la base.'],
    'webprofiler'    => [Finding::HIGH,     'Publica la barra de depuración con consultas, servicios y configuración.'],
    'kint'           => [Finding::MEDIUM,   'Volcados de depuración en la salida.'],
    'restui'         => [Finding::MEDIUM,   'Interfaz para exponer recursos REST; útil, pero conviene saber que está.'],
    'simpletest'     => [Finding::MEDIUM,   'Ejecutor de pruebas en producción.'],
    'update'         => [Finding::INFO,     ''],
  ];

  /**
   * @return array<int, Finding>
   */
  public function run(): array {
    $findings = [];
    $config = \Drupal::configFactory();

    // ── Errores en pantalla ────────────────────────────────────────────────
    try {
      $errorLevel = (string) $config->get('system.logging')->get('error_level');
      if ($errorLevel === 'verbose' || $errorLevel === 'all') {
        $findings[] = new Finding(
          id: 'config.error_display',
          severity: $errorLevel === 'verbose' ? Finding::HIGH : Finding::MEDIUM,
          title: 'El sitio muestra errores de PHP a los visitantes',
          detail: sprintf(
            'El nivel de registro es "%s". Un error muestra rutas del servidor, nombres de tablas y a veces fragmentos de consulta — es reconocimiento gratis para quien está probando.',
            $errorLevel,
          ),
          remediation: 'Poné "Ninguno" en /admin/config/development/logging y leé los errores en el registro.',
          context: ['level' => $errorLevel],
        );
      }
    }
    catch (\Throwable $e) {
    }

    // ── Avisos de actualización ────────────────────────────────────────────
    try {
      if (!\Drupal::moduleHandler()->moduleExists('update')) {
        $findings[] = new Finding(
          id: 'config.update_module_off',
          severity: Finding::HIGH,
          title: 'El módulo de actualizaciones está desinstalado',
          detail: 'Sin él, el sitio no se entera de que salió una versión de seguridad. Los avisos de Drupal se publican con el detalle de la vulnerabilidad ya público.',
          remediation: 'Instalá "Update Manager" y configurá el aviso por correo.',
        );
      }
      else {
        $notify = $config->get('update.settings')->get('notification.emails') ?? [];
        if (empty($notify)) {
          $findings[] = new Finding(
            id: 'config.update_no_notification',
            severity: Finding::MEDIUM,
            title: 'Nadie recibe los avisos de actualización',
            detail: 'El módulo está activo pero no hay ninguna dirección configurada, así que el aviso queda esperando a que alguien entre a mirar el panel.',
            remediation: 'Agregá al menos una dirección en /admin/reports/updates/settings.',
          );
        }
      }
    }
    catch (\Throwable $e) {
    }

    // ── Cron ───────────────────────────────────────────────────────────────
    try {
      $last = (int) \Drupal::state()->get('system.cron_last', 0);
      $age = time() - $last;
      if ($last === 0 || $age > 172800) {
        $findings[] = new Finding(
          id: 'config.cron_stale',
          severity: Finding::MEDIUM,
          title: $last === 0 ? 'El cron nunca corrió' : sprintf('El cron no corre hace %d días', (int) floor($age / 86400)),
          detail: 'Sin cron no se revisan actualizaciones, no se limpian sesiones y no se ejecuta nada programado — incluido este mismo módulo.',
          remediation: 'Configurá el cron del sistema apuntando a drush cron, no el cron por visita.',
          context: ['days' => $last === 0 ? -1 : (int) floor($age / 86400)],
        );
      }
    }
    catch (\Throwable $e) {
    }

    // ── Host de confianza ──────────────────────────────────────────────────
    try {
      $patterns = \Drupal\Core\Site\Settings::get('trusted_host_patterns', []);
      if (empty($patterns)) {
        $findings[] = new Finding(
          id: 'config.no_trusted_hosts',
          severity: Finding::HIGH,
          title: 'No hay patrones de host de confianza configurados',
          detail: 'Sin esto, el sitio acepta cualquier cabecera Host. Es lo que permite envenenar enlaces de restablecimiento de contraseña para que apunten al servidor del atacante.',
          remediation: 'Definí $settings[\'trusted_host_patterns\'] en settings.php con los dominios reales del sitio.',
        );
      }
    }
    catch (\Throwable $e) {
    }

    // ── Registro y verificación de cuentas ─────────────────────────────────
    try {
      $userSettings = $config->get('user.settings');
      $register = (string) $userSettings->get('register');
      $verify = (bool) $userSettings->get('verify_mail');

      if ($register === 'visitors') {
        $findings[] = new Finding(
          id: 'config.open_registration',
          severity: $verify ? Finding::LOW : Finding::MEDIUM,
          title: 'Cualquiera puede crear una cuenta sin aprobación',
          detail: $verify
            ? 'El registro está abierto con verificación por correo. Es válido para un sitio con comunidad; conviene que sea deliberado.'
            : 'El registro está abierto y SIN verificación de correo: se pueden crear cuentas en masa con direcciones inventadas.',
          remediation: $verify
            ? 'Si el sitio no necesita registro público, cambialo a "sólo administradores".'
            : 'Activá la verificación por correo en /admin/config/people/accounts.',
          context: ['register' => $register, 'verify_mail' => $verify ? 1 : 0],
        );
      }
    }
    catch (\Throwable $e) {
    }

    // ── Límite de intentos de acceso ───────────────────────────────────────
    try {
      $flood = $config->get('user.flood');
      $ipLimit = (int) ($flood->get('ip_limit') ?? 0);
      $userLimit = (int) ($flood->get('user_limit') ?? 0);
      if ($ipLimit === 0 || $ipLimit > 100 || $userLimit === 0 || $userLimit > 20) {
        $findings[] = new Finding(
          id: 'config.weak_flood_control',
          severity: Finding::HIGH,
          title: 'El límite de intentos de acceso es débil o no existe',
          detail: sprintf(
            'Límite por IP: %s · por cuenta: %s. Sin un tope estricto, un nombre de usuario conocido más un diccionario alcanzan.',
            $ipLimit ?: 'sin límite',
            $userLimit ?: 'sin límite',
          ),
          remediation: 'Bajá user.flood.user_limit a 5 y ip_limit a 50, o instalá un módulo de protección del login.',
          context: ['ip_limit' => $ipLimit, 'user_limit' => $userLimit],
        );
      }
    }
    catch (\Throwable $e) {
    }

    // ── Formatos de texto peligrosos para roles amplios ────────────────────
    $findings = array_merge($findings, $this->textFormats());

    // ── Módulos riesgosos activos ──────────────────────────────────────────
    try {
      $handler = \Drupal::moduleHandler();
      foreach (self::RISKY_MODULES as $name => [$severity, $why]) {
        if ($why === '' || !$handler->moduleExists($name)) {
          continue;
        }
        $findings[] = new Finding(
          id: 'config.risky_module.' . $name,
          severity: $severity,
          title: sprintf('El módulo "%s" está activo', $name),
          detail: $why,
          remediation: sprintf('Desinstalá "%s" en producción. Si hace falta en desarrollo, mantenelo fuera del entorno público.', $name),
          context: ['module' => $name],
        );
      }
    }
    catch (\Throwable $e) {
    }

    // ── Actualizaciones de base pendientes ─────────────────────────────────
    try {
      require_once DRUPAL_ROOT . '/core/includes/install.inc';
      require_once DRUPAL_ROOT . '/core/includes/update.inc';
      if (function_exists('update_get_update_list')) {
        drupal_load_updates();
        $pending = update_get_update_list();
        if (!empty($pending)) {
          $findings[] = new Finding(
            id: 'config.pending_db_updates',
            severity: Finding::HIGH,
            title: sprintf('%d módulo(s) con actualizaciones de base pendientes', count($pending)),
            detail: 'El código está actualizado pero la base no. Es el estado en que un parche de seguridad está instalado y **no aplicado**.',
            remediation: 'Corré drush updatedb (o /update.php) y verificá el resultado.',
            context: ['modules' => implode(',', array_slice(array_keys($pending), 0, 20))],
          );
        }
      }
    }
    catch (\Throwable $e) {
      // En algunos entornos update.inc no se puede cargar fuera de update.php.
    }

    // ── Correo del sitio ───────────────────────────────────────────────────
    try {
      $mail = (string) $config->get('system.site')->get('mail');
      if ($mail === '' || str_contains($mail, 'example.com') || str_starts_with($mail, 'admin@')) {
        $findings[] = new Finding(
          id: 'config.site_mail',
          severity: Finding::LOW,
          title: 'La dirección de correo del sitio es genérica o está vacía',
          detail: 'Es la dirección desde la que salen los restablecimientos de contraseña. Una genérica termina en spam y hace que el usuario no reciba el correo que pidió.',
          remediation: 'Poné una dirección real del dominio, con SPF y DKIM configurados.',
        );
      }
    }
    catch (\Throwable $e) {
    }

    return $findings;
  }

  /**
   * Formatos de texto que permiten HTML peligroso a roles amplios.
   *
   * Es la vía clásica de XSS almacenado en Drupal: un formato con filtro de
   * HTML desactivado, disponible para el rol autenticado.
   *
   * @return array<int, Finding>
   */
  private function textFormats(): array {
    $out = [];
    try {
      $formats = \Drupal::entityTypeManager()->getStorage('filter_format')->loadMultiple();
    }
    catch (\Throwable $e) {
      return [];
    }

    foreach ($formats as $id => $format) {
      if (method_exists($format, 'status') && !$format->status()) {
        continue;
      }
      $roles = method_exists($format, 'get') ? ($format->get('roles') ?? []) : [];
      // Un formato restringido a administradores es correcto: ellos ya pueden
      // todo. El problema es cuando lo alcanza cualquiera.
      $broad = array_intersect((array) $roles, ['anonymous', 'authenticated']);
      if (empty($broad)) {
        continue;
      }

      $filters = method_exists($format, 'filters') ? $format->filters() : NULL;
      $htmlFilterOn = FALSE;
      $escapeOn = FALSE;
      if ($filters) {
        foreach (['filter_html', 'filter_html_escape'] as $fid) {
          try {
            $f = $filters->has($fid) ? $filters->get($fid) : NULL;
            if ($f && !empty($f->status)) {
              if ($fid === 'filter_html') {
                $htmlFilterOn = TRUE;
              }
              else {
                $escapeOn = TRUE;
              }
            }
          }
          catch (\Throwable $e) {
          }
        }
      }

      if (!$htmlFilterOn && !$escapeOn) {
        $isAnon = in_array('anonymous', (array) $roles, TRUE);
        $out[] = new Finding(
          id: 'config.text_format.' . $id,
          severity: $isAnon ? Finding::CRITICAL : Finding::HIGH,
          title: sprintf('El formato de texto "%s" permite HTML sin filtrar', $id),
          detail: sprintf(
            'Está disponible para el rol %s y no tiene activo ni el filtro de HTML permitido ni el escapado. Es la vía clásica de XSS almacenado: el atacante deja el script guardado y lo ejecuta el próximo que mire la página.',
            implode(' y ', $broad),
          ),
          remediation: 'Activá "Limit allowed HTML tags" en ese formato, o restringilo a roles de confianza en /admin/config/content/formats.',
          context: ['format' => (string) $id, 'roles' => implode(',', (array) $roles)],
        );
      }
    }

    return $out;
  }

}
