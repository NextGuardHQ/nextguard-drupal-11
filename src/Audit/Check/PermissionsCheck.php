<?php

namespace Drupal\nextguard\Audit\Check;

use Drupal\nextguard\Audit\Finding;

/**
 * Permisos y roles.
 *
 * Es el chequeo que más devuelve en sitios reales, y el que un escaneo desde
 * afuera **no puede hacer**: los permisos no se ven por HTTP. Un rol anónimo
 * con `administer nodes` no cambia nada en la portada — hasta que alguien lo
 * usa.
 */
final class PermissionsCheck {

  /**
   * Permisos que nunca deberían estar en manos de un anónimo o de un
   * autenticado cualquiera, con la severidad que corresponde a cada uno.
   *
   * La lista es explícita y no un patrón `administer *`: hay permisos que
   * empiezan con "administer" y son inocuos (`administer own comments`), y hay
   * catastróficos que no lo llevan (`bypass node access`). Adivinar por prefijo
   * daría ruido en un lado y silencio en el otro.
   */
  private const DANGEROUS = [
    // Toma total del sitio.
    'administer permissions'        => Finding::CRITICAL,
    'administer users'              => Finding::CRITICAL,
    'administer modules'            => Finding::CRITICAL,
    'administer software updates'   => Finding::CRITICAL,
    'administer site configuration' => Finding::CRITICAL,
    'administer account settings'   => Finding::CRITICAL,
    'administer filters'            => Finding::CRITICAL,
    // Ejecución de código / plantillas.
    'use PHP for settings'          => Finding::CRITICAL,
    'administer views'              => Finding::HIGH,
    // Salteo de control de acceso.
    'bypass node access'            => Finding::CRITICAL,
    'access all views'              => Finding::HIGH,
    'view all revisions'            => Finding::MEDIUM,
    // Contenido y estructura.
    'administer nodes'              => Finding::HIGH,
    'administer content types'      => Finding::HIGH,
    'administer taxonomy'           => Finding::MEDIUM,
    'administer menu'               => Finding::MEDIUM,
    'administer blocks'             => Finding::MEDIUM,
    'administer themes'             => Finding::HIGH,
    'administer languages'          => Finding::MEDIUM,
    // Datos y diagnóstico.
    'access site reports'           => Finding::MEDIUM,
    'view site reports'             => Finding::MEDIUM,
    'access devel information'      => Finding::HIGH,
    'administer url aliases'        => Finding::LOW,
    // Archivos.
    'administer files'              => Finding::HIGH,
  ];

  /**
   * @return array<int, Finding>
   */
  public function run(): array {
    $findings = [];

    try {
      $storage = \Drupal::entityTypeManager()->getStorage('user_role');
      /** @var \Drupal\user\RoleInterface[] $roles */
      $roles = $storage->loadMultiple();
    }
    catch (\Throwable $e) {
      // Un sitio sin el módulo user instalado no es un sitio Drupal normal,
      // pero tampoco es motivo para tumbar el cron.
      return [];
    }

    $adminRoles = [];

    foreach ($roles as $rid => $role) {
      $isAdmin = method_exists($role, 'isAdmin') && $role->isAdmin();
      if ($isAdmin) {
        $adminRoles[] = $rid;
      }

      // Un rol con la bandera de administrador tiene TODOS los permisos, así
      // que enumerar los suyos no dice nada: lo que importa es cuántos hay.
      if ($isAdmin) {
        continue;
      }

      $permissions = method_exists($role, 'getPermissions') ? $role->getPermissions() : [];
      $hits = [];
      $worst = Finding::LOW;

      foreach ($permissions as $permission) {
        if (!isset(self::DANGEROUS[$permission])) {
          continue;
        }
        $hits[] = $permission;
        $worst = $this->worse($worst, self::DANGEROUS[$permission]);
      }

      if (empty($hits)) {
        continue;
      }

      sort($hits);
      $isAnonymous = ($rid === 'anonymous');

      $findings[] = new Finding(
        id: 'perm.role.' . $rid,
        // Cualquiera de estos en manos del anónimo sube a crítico: no hace
        // falta ni una cuenta para usarlo.
        severity: $isAnonymous ? Finding::CRITICAL : $worst,
        title: $isAnonymous
          ? 'Visitantes sin cuenta tienen permisos de administración'
          : sprintf('El rol "%s" tiene permisos peligrosos', $rid),
        detail: sprintf(
          '%s permiso(s) sensibles otorgados al rol "%s": %s.',
          count($hits),
          $rid,
          implode(', ', array_slice($hits, 0, 12)),
        ),
        remediation: 'Revisá /admin/people/permissions y quitá estos permisos del rol. '
          . 'Si alguno hace falta, creá un rol específico y asignalo sólo a quien lo necesite.',
        context: ['role' => $rid, 'count' => count($hits), 'permissions' => implode(',', $hits)],
      );
    }

    // Más de un rol con la bandera de administrador: cada uno es una llave
    // maestra, y suelen quedar de migraciones olvidadas.
    if (count($adminRoles) > 1) {
      $findings[] = new Finding(
        id: 'perm.multiple_admin_roles',
        severity: Finding::MEDIUM,
        title: 'Hay más de un rol con permisos totales',
        detail: sprintf(
          '%d roles llevan la bandera de administrador (%s). Cada uno concede TODOS los permisos, incluidos los que se agreguen en el futuro.',
          count($adminRoles),
          implode(', ', $adminRoles),
        ),
        remediation: 'Dejá un solo rol administrador y reasigná a los usuarios de los demás.',
        context: ['roles' => implode(',', $adminRoles), 'count' => count($adminRoles)],
      );
    }

    if (empty($adminRoles)) {
      $findings[] = new Finding(
        id: 'perm.no_admin_role',
        severity: Finding::LOW,
        title: 'Ningún rol tiene la bandera de administrador',
        detail: 'Sin un rol marcado como administrador, los permisos nuevos que traigan los módulos no se otorgan a nadie automáticamente y pueden quedar accesibles por caminos inesperados.',
        remediation: 'Marcá el rol de administración en /admin/people/roles.',
      );
    }

    return $findings;
  }

  private function worse(string $a, string $b): string {
    $rank = [
      Finding::INFO => 0,
      Finding::LOW => 1,
      Finding::MEDIUM => 2,
      Finding::HIGH => 3,
      Finding::CRITICAL => 4,
    ];
    return ($rank[$b] ?? 0) > ($rank[$a] ?? 0) ? $b : $a;
  }

}
