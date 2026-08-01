<?php

namespace Drupal\nextguard\Audit\Check;

use Drupal\nextguard\Audit\Finding;

/**
 * Higiene de cuentas.
 *
 * ## Lo que se manda y lo que no
 *
 * De acá **no sale ni un nombre de usuario ni un correo**. Cuando hay que
 * señalar una cuenta va el `uid` y el nombre enmascarado, que le alcanza al
 * dueño del sitio para saber cuál es y no le sirve a nadie más.
 *
 * Tampoco se toca la contraseña: no se lee el hash, no se prueba, no se compara.
 * "Usuario con nombre débil" es exactamente eso — el **nombre**, que es lo que
 * un atacante adivina primero para después probar contraseñas contra él.
 */
final class UsersCheck {

  /**
   * Nombres que un ataque de fuerza bruta prueba en los primeros intentos.
   *
   * El nombre no es un secreto, pero sí es la mitad del par: con el nombre
   * conocido, la fuerza bruta sólo tiene que adivinar la contraseña. Un nombre
   * predecible convierte el login en un problema de un factor.
   */
  private const WEAK_NAMES = [
    'admin', 'administrator', 'administrador', 'root', 'superadmin', 'sysadmin',
    'webmaster', 'drupal', 'test', 'testing', 'demo', 'user', 'usuario',
    'guest', 'invitado', 'info', 'support', 'soporte', 'operator', 'manager',
    'developer', 'dev', 'temp', 'backup', 'sa', 'master',
  ];

  /** Días sin entrar tras los cuales una cuenta con permisos es un riesgo. */
  private const STALE_DAYS = 180;

  /**
   * @return array<int, Finding>
   */
  public function run(): array {
    try {
      $storage = \Drupal::entityTypeManager()->getStorage('user');
    }
    catch (\Throwable $e) {
      return [];
    }

    $findings = [];

    // Se recorre por lotes: un sitio con 200.000 usuarios no puede cargarlos
    // todos en memoria durante un cron.
    $weak = [];
    $staleAdmins = [];
    $neverLoggedAdmins = [];
    $blockedAdmins = [];
    $adminCount = 0;
    $total = 0;
    $now = time();

    try {
      $adminRoleIds = $this->adminRoleIds();
      $ids = $storage->getQuery()->accessCheck(FALSE)->condition('uid', 0, '>')->execute();
      $total = count($ids);

      foreach (array_chunk(array_values($ids), 200) as $chunk) {
        /** @var \Drupal\user\UserInterface[] $users */
        $users = $storage->loadMultiple($chunk);
        foreach ($users as $user) {
          $uid = (int) $user->id();
          $name = (string) $user->getAccountName();
          $roles = method_exists($user, 'getRoles') ? $user->getRoles() : [];
          $isAdmin = (bool) array_intersect($roles, $adminRoleIds) || $uid === 1;
          $lastAccess = (int) ($user->getLastAccessedTime() ?? 0);

          if (in_array(mb_strtolower($name), self::WEAK_NAMES, TRUE)) {
            $weak[] = ['uid' => $uid, 'name' => Finding::mask($name), 'admin' => $isAdmin];
          }

          if (!$isAdmin) {
            continue;
          }
          $adminCount++;

          if (!$user->isActive()) {
            $blockedAdmins[] = $uid;
          }
          elseif ($lastAccess === 0) {
            $neverLoggedAdmins[] = $uid;
          }
          elseif (($now - $lastAccess) > (self::STALE_DAYS * 86400)) {
            $staleAdmins[] = ['uid' => $uid, 'days' => (int) floor(($now - $lastAccess) / 86400)];
          }
        }
      }
    }
    catch (\Throwable $e) {
      \Drupal::logger('nextguard')->notice('Auditoría de usuarios incompleta: @m', ['@m' => $e->getMessage()]);
    }

    // ── Nombres predecibles ────────────────────────────────────────────────
    if (!empty($weak)) {
      $withAdmin = array_values(array_filter($weak, static fn ($w) => $w['admin']));
      $labels = array_map(
        static fn ($w) => sprintf('uid %d (%s)', $w['uid'], $w['name']),
        array_slice($weak, 0, 10),
      );

      $findings[] = new Finding(
        id: 'users.weak_names',
        // Un nombre predecible en una cuenta con permisos es la mitad del
        // trabajo hecho para quien va a probar contraseñas.
        severity: !empty($withAdmin) ? Finding::HIGH : Finding::MEDIUM,
        title: sprintf('%d cuenta(s) con nombre de usuario predecible', count($weak)),
        detail: sprintf(
          'Nombres como "admin" o "test" son los primeros que prueba un ataque de fuerza bruta: con el nombre conocido, sólo queda adivinar la contraseña. Cuentas: %s.%s',
          implode(', ', $labels),
          !empty($withAdmin) ? sprintf(' %d de ellas tienen permisos de administración.', count($withAdmin)) : '',
        ),
        remediation: 'Renombrá esas cuentas a algo no adivinable y activá el límite de intentos de acceso. '
          . 'El nombre no es un secreto, pero deja de ser un regalo.',
        context: ['count' => count($weak), 'admins' => count($withAdmin)],
      );
    }

    // ── uid 1 ──────────────────────────────────────────────────────────────
    try {
      $root = $storage->load(1);
      if ($root) {
        $rootName = mb_strtolower((string) $root->getAccountName());
        if (in_array($rootName, self::WEAK_NAMES, TRUE)) {
          $findings[] = new Finding(
            id: 'users.uid1_predictable',
            severity: Finding::HIGH,
            title: 'El superusuario (uid 1) tiene un nombre predecible',
            detail: 'La cuenta uid 1 de Drupal ignora el sistema de permisos: puede todo, siempre. Con un nombre adivinable es el objetivo natural de cualquier intento de acceso.',
            remediation: 'Renombrala, poné una contraseña larga y usá una cuenta de trabajo distinta para el día a día.',
            context: ['name' => Finding::mask((string) $root->getAccountName())],
          );
        }
        if (!$root->isActive()) {
          $findings[] = new Finding(
            id: 'users.uid1_blocked',
            severity: Finding::INFO,
            title: 'El superusuario (uid 1) está bloqueado',
            detail: 'No es un problema en sí —muchos equipos lo bloquean a propósito—, pero conviene que sea una decisión y no un olvido.',
          );
        }
      }
    }
    catch (\Throwable $e) {
      // Sin uid 1 no hay nada que reportar.
    }

    // ── Cuentas con permisos que nadie usa ─────────────────────────────────
    if (!empty($neverLoggedAdmins)) {
      $findings[] = new Finding(
        id: 'users.admin_never_logged_in',
        severity: Finding::MEDIUM,
        title: sprintf('%d cuenta(s) de administración que nunca entraron', count($neverLoggedAdmins)),
        detail: 'Una cuenta con permisos que nunca se usó suele ser de una migración o de un proveedor que ya no está. Sigue siendo una puerta.',
        remediation: 'Bloqueala o borrala. Si hace falta más adelante, se vuelve a crear.',
        context: ['uids' => implode(',', array_slice($neverLoggedAdmins, 0, 20)), 'count' => count($neverLoggedAdmins)],
      );
    }

    if (!empty($staleAdmins)) {
      $findings[] = new Finding(
        id: 'users.admin_stale',
        severity: Finding::MEDIUM,
        title: sprintf('%d administrador(es) sin entrar hace más de %d días', count($staleAdmins), self::STALE_DAYS),
        detail: sprintf(
          'Cuentas: %s. Una credencial que nadie usa es una credencial que nadie nota si se la roban.',
          implode(', ', array_map(static fn ($s) => sprintf('uid %d (%d días)', $s['uid'], $s['days']), array_slice($staleAdmins, 0, 10))),
        ),
        remediation: 'Confirmá con cada persona si sigue necesitando el acceso; bloqueá el resto.',
        context: ['count' => count($staleAdmins)],
      );
    }

    if (!empty($blockedAdmins)) {
      $findings[] = new Finding(
        id: 'users.admin_blocked',
        severity: Finding::LOW,
        title: sprintf('%d cuenta(s) bloqueada(s) conservan el rol de administración', count($blockedAdmins)),
        detail: 'Bloquear impide entrar, pero el rol queda puesto: si alguien reactiva la cuenta, vuelve con todos los permisos.',
        remediation: 'Al bloquear una cuenta, quitale también los roles.',
        context: ['uids' => implode(',', array_slice($blockedAdmins, 0, 20))],
      );
    }

    // ── Proporción de administradores ──────────────────────────────────────
    if ($adminCount > 0 && $total > 0) {
      $ratio = $adminCount / max(1, $total);
      if ($adminCount >= 10 && $ratio > 0.25) {
        $findings[] = new Finding(
          id: 'users.too_many_admins',
          severity: Finding::MEDIUM,
          title: sprintf('%d de %d cuentas tienen permisos de administración', $adminCount, $total),
          detail: 'Cuando administrar es el estado por defecto, el permiso deja de ser una decisión y el daño de una sola credencial robada es total.',
          remediation: 'Definí roles por tarea (editor, revisor) y dejá administración para quien realmente configura el sitio.',
          context: ['admins' => $adminCount, 'total' => $total],
        );
      }
    }

    // Contexto, no hallazgo: sirve para dimensionar el resto del informe.
    $findings[] = new Finding(
      id: 'users.inventory',
      severity: Finding::INFO,
      title: sprintf('%d cuentas, %d con permisos de administración', $total, $adminCount),
      detail: 'Conteo para dimensionar el resto de los hallazgos. No se envían nombres ni correos.',
      context: ['total' => $total, 'admins' => $adminCount],
    );

    return $findings;
  }

  /**
   * @return array<int, string>
   */
  private function adminRoleIds(): array {
    try {
      $roles = \Drupal::entityTypeManager()->getStorage('user_role')->loadMultiple();
      $ids = [];
      foreach ($roles as $rid => $role) {
        if (method_exists($role, 'isAdmin') && $role->isAdmin()) {
          $ids[] = (string) $rid;
        }
      }
      // `administrator` es el rol que trae el perfil estándar. Si no está
      // marcado como admin pero existe, igual cuenta: en la práctica lo es.
      if (!in_array('administrator', $ids, TRUE) && isset($roles['administrator'])) {
        $ids[] = 'administrator';
      }
      return $ids;
    }
    catch (\Throwable $e) {
      return ['administrator'];
    }
  }

}
