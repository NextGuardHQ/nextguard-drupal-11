<?php

namespace Drupal\nextguard\Audit;

/**
 * Un hallazgo de la auditoría interna.
 *
 * ## Qué NO lleva un hallazgo
 *
 * **Nunca un nombre de usuario, un correo, un hash de contraseña ni el
 * contenido de un archivo de configuración.** El módulo corre dentro del sitio
 * del cliente y ve todo; lo que manda a NextGuard es el *diagnóstico*, no el
 * padrón. Un listado de usuarios saliendo hacia nosotros sería recolección de
 * datos personales nueva, y el catálogo de datos declarados existe justamente
 * para que eso no pase por descuido.
 *
 * Cuando hace falta señalar una cuenta concreta —para que el administrador
 * sepa cuál arreglar— va el **uid** y el nombre **enmascarado** (`ad***`). El
 * uid ya lo sabe el dueño del sitio y no identifica a nadie fuera de él.
 */
final class Finding {

  public const CRITICAL = 'CRITICAL';
  public const HIGH     = 'HIGH';
  public const MEDIUM   = 'MEDIUM';
  public const LOW      = 'LOW';
  public const INFO     = 'INFO';

  /**
   * @param string $id
   *   Identificador estable del chequeo (`perm.anonymous.dangerous`). Estable
   *   a propósito: es la clave por la que el servidor deduplica entre syncs, así
   *   que renombrarlo crea un hallazgo "nuevo" y resucita algo ya arreglado.
   * @param array<string, scalar|null> $context
   *   Datos de apoyo, ya recortados. Sin PII.
   */
  public function __construct(
    public readonly string $id,
    public readonly string $severity,
    public readonly string $title,
    public readonly string $detail,
    public readonly string $remediation = '',
    public readonly array $context = [],
  ) {}

  /**
   * Enmascara un nombre para que sirva de pista sin ser el dato.
   *
   * `administrator` → `ad***`. Dos caracteres alcanzan para que el dueño del
   * sitio reconozca cuál es, y no alcanzan para reconstruirlo desde afuera.
   */
  public static function mask(string $value): string {
    $value = trim($value);
    if ($value === '') {
      return '';
    }
    $head = mb_substr($value, 0, min(2, mb_strlen($value)));
    return $head . '***';
  }

  /**
   * @return array<string, mixed>
   */
  public function toArray(): array {
    return [
      'id'          => $this->id,
      'severity'    => $this->severity,
      'title'       => $this->title,
      'detail'      => $this->detail,
      'remediation' => $this->remediation,
      'context'     => $this->context,
    ];
  }

}
