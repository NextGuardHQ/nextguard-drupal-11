<?php

namespace Drupal\nextguard\Audit\Check;

use Drupal\nextguard\Audit\Finding;

/**
 * Permisos de archivos y rutas.
 *
 * Lo que se mira desde adentro y no se puede mirar desde afuera: si
 * `settings.php` es escribible, si el directorio de archivos privados está
 * dentro del docroot, si falta el `.htaccess` que impide ejecutar PHP subido.
 *
 * **No se lee el contenido de ningún archivo.** Sólo se pregunta si existe y
 * qué permisos tiene: `settings.php` contiene las credenciales de la base y no
 * hay ninguna razón para que su contenido salga del servidor.
 */
final class FilesystemCheck {

  /**
   * @return array<int, Finding>
   */
  public function run(): array {
    $findings = [];
    $root = defined('DRUPAL_ROOT') ? DRUPAL_ROOT : '';
    if ($root === '') {
      return [];
    }

    $sitePath = '';
    try {
      $sitePath = \Drupal::getContainer()->getParameter('site.path');
    }
    catch (\Throwable $e) {
      $sitePath = 'sites/default';
    }

    // ── settings.php escribible ────────────────────────────────────────────
    $settings = $root . '/' . $sitePath . '/settings.php';
    if (is_file($settings)) {
      if (is_writable($settings)) {
        $findings[] = new Finding(
          id: 'fs.settings_writable',
          severity: Finding::HIGH,
          title: 'settings.php es escribible por el servidor web',
          detail: 'Contiene las credenciales de la base y la sal del sitio. Si el proceso de PHP puede escribirlo, cualquier fallo que permita escribir archivos se convierte en control total y persistente.',
          remediation: 'Dejalo en 444 (sólo lectura) y el directorio del sitio en 555. Se afloja sólo para actualizar y se vuelve a cerrar.',
          context: ['perms' => substr(sprintf('%o', @fileperms($settings)), -4)],
        );
      }
    }

    $siteDir = $root . '/' . $sitePath;
    if (is_dir($siteDir) && is_writable($siteDir)) {
      $findings[] = new Finding(
        id: 'fs.site_dir_writable',
        severity: Finding::MEDIUM,
        title: sprintf('El directorio %s es escribible', $sitePath),
        detail: 'Permite crear archivos nuevos junto a la configuración del sitio, incluido un settings.local.php que Drupal cargaría.',
        remediation: 'Poné el directorio en 555 salvo durante una actualización.',
        context: ['perms' => substr(sprintf('%o', @fileperms($siteDir)), -4)],
      );
    }

    // ── Directorio público: .htaccess anti-ejecución ───────────────────────
    try {
      $publicPath = \Drupal\Core\StreamWrapper\PublicStream::basePath();
      $publicDir = $root . '/' . ltrim((string) $publicPath, '/');
      if (is_dir($publicDir) && !is_file($publicDir . '/.htaccess')) {
        $findings[] = new Finding(
          id: 'fs.public_no_htaccess',
          severity: Finding::HIGH,
          title: 'Falta el .htaccess del directorio de archivos subidos',
          detail: 'Drupal lo escribe para impedir que se ejecute PHP subido. Sin él —y en Nginx nunca aplica— un archivo subido con extensión ejecutable puede correrse.',
          remediation: 'En Apache, restauralo. En Nginx no sirve: bloqueá la ejecución de PHP bajo el directorio de archivos en la configuración del servidor.',
          context: ['path' => (string) $publicPath],
        );
      }
    }
    catch (\Throwable $e) {
    }

    // ── Archivos privados dentro del docroot ───────────────────────────────
    try {
      $private = \Drupal\Core\Site\Settings::get('file_private_path', '');
      if ($private === '') {
        $findings[] = new Finding(
          id: 'fs.no_private_path',
          severity: Finding::LOW,
          title: 'No hay directorio de archivos privados configurado',
          detail: 'Todo lo que se suba queda accesible por URL directa, sin pasar por control de acceso. Importa si el sitio maneja adjuntos que no son públicos.',
          remediation: 'Definí $settings[\'file_private_path\'] FUERA del docroot.',
        );
      }
      elseif (str_starts_with(realpath($private) ?: $private, realpath($root) ?: $root)) {
        $findings[] = new Finding(
          id: 'fs.private_inside_docroot',
          severity: Finding::HIGH,
          title: 'El directorio de archivos privados está dentro del docroot',
          detail: 'Estando bajo la raíz web, el servidor puede servirlo directamente y el control de acceso de Drupal se saltea con la URL correcta.',
          remediation: 'Movelo fuera del docroot y actualizá $settings[\'file_private_path\'].',
        );
      }
    }
    catch (\Throwable $e) {
    }

    // ── Archivos de instalación olvidados ──────────────────────────────────
    foreach (['install.php', 'update.php', 'web.config', 'CHANGELOG.txt'] as $name) {
      $path = $root . '/' . $name;
      if (!is_file($path)) {
        continue;
      }
      if ($name === 'CHANGELOG.txt') {
        $findings[] = new Finding(
          id: 'fs.changelog_present',
          severity: Finding::LOW,
          title: 'CHANGELOG.txt está presente en la raíz',
          detail: 'Es la forma más rápida de leer la versión exacta del core desde afuera, sin autenticarse. No es una vulnerabilidad; es decirle al atacante qué exploits probar.',
          remediation: 'Borralo del despliegue o bloqueá su acceso en el servidor web.',
        );
      }
    }

    return $findings;
  }

}
