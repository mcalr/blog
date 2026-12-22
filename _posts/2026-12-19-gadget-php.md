---
title: "Developing a Custom Gadget Chain for PHP Deserialization"
date: 2026-12-19 18:00:00 +0100
categories: [Laboratorio]
tags: [php, web]
---

# PortSwigger Lab: Developing a Custom Gadget Chain for PHP Deserialization

> **Categoría:** Insecure Deserialization  
> **Dificultad:** Expert  
> **Vulnerabilidad:** PHP Object Injection / Custom Gadget Chain  
> **Herramientas:** Burp Suite, CyberChef

## Objetivo

El objetivo del laboratorio consiste en desarrollar una cadena de gadgets personalizada en PHP para explotar un proceso de deserialización inseguro y provocar la eliminación del archivo `/home/carlos/morale.txt`.

Para construir la cadena fue necesario analizar cómo interactúan:

- `serialize()` y `unserialize()`
- `__sleep()` y `__wakeup()`
- Propiedades dinámicas
- El método mágico `__get()`
- Callbacks almacenados en propiedades
- El flujo de objetos entre las diferentes clases

## Identificación

Primero nos loggeamos con el usuario `wiener` y la contraseña `peter` que nos da el laboratorio. Analizando las peticiones con Burp Suite, vemos que la cookie del usuario parece tener datos codificados en Base64. Si los decodificamos, veremos que el contenido corresponde a un objeto PHP serializado.
![Cookie decodificada](/assets/img/gadget-php/cookie.png)

Para poder crear una Gadget Chain propia, será necesario conseguir el código fuente de la aplicación web. Dentro de `Target`revisamos los archivos, y vemos que hay uno llamado `CustomTemplate.php`.
![Ficheros del Target](/assets/img/gadget-php/files.png)

Mandamos la petición interceptada al Repeater, y buscamos recuperar el código fuente. Aquí el laboratorio nos da una pista: si insertamos `~` después del nombre del archivo que queremos obtener, se realizará una copia de este.
![Código recuperado desde Repeater](/assets/img/gadget-php/code.png)

## Análisis

Las clases que contiene el código fuente recuperado son las siguientes:

- `CustomTemplate`
- `Product`
- `Description`
- `DefaultMap`

La idea es encontrar algún método o funcionalidad que nos permita construir una cadena de ejecución hasta conseguir ejecutar un comando en el servidor. El primer candidato es `DefaultMap`.

### `DefaultMap`

Esta clase contiene el método mágico `__get()`. Este se ejecuta cuando se intenta leer una propiedad que no existe o que no es accesible desde el contexto en el que se realiza el acceso.

En `DefaultMap`, `__get()` recibe el nombre de la propiedad que se intentó leer y utiliza el callback almacenado en la clase para ejecutar una función con dicho nombre como parámetro.

```php
private $callback;

public function __get($name) {
    return call_user_func($this->callback, $name);
}
```

Esta función es la que nos permite llegar a la ejecución del callback. Sin embargo, necesitaremos otras clases que nos permitan provocar la llamada a `__get()` y establecer el valor de `callback`.

### `CustomTemplate`

Esta clase contiene tres métodos relevantes. El primero consiste en un constructor. Vemos que contiene un comentario que dice que `$this->build_product()` se ejecuta dos veces dentro de la misma clase. Esto me resultó interesante, ya que en principio parecía código duplicado sin razón aparente, pero después de analizar la clase, me di cuenta de que se trataba de una pista.

El método `__wakeup()` ejecuta únicamente `$this->build_product()`, por lo que parece redundante, ya que esto también lo hace el constructor. Sin embargo, la diferencia está en cuándo se ejecutan ambos métodos. Mientras que `__construct()` se ejecuta cuando se crea un objeto mediante `new CustomTemplate`, `__wakeup()` es un método mágico que PHP ejecuta automáticamente cuando un objeto es reconstruido mediante `unserialize()`.

Por último, `__sleep()` se ejecuta durante la serialización de un objeto mediante `serialize()`. En este caso, indica qué propiedades de `CustomTemplate` deben formar parte de los datos serializados, lo que nos da una pista de cómo escribir nuestro payload.

```php
private $default_desc_type;
private $desc;
public $product;

public function __construct($desc_type='HTML_DESC') {
    $this->desc = new Description();
    $this->default_desc_type = $desc_type;
    // Carlos thought this is cool, having a function called in two places... what a genius
    $this->build_product();
}

public function __sleep() {
    return ["default_desc_type", "desc"];
}

public function __wakeup() {
    $this->build_product();
}
```

### `Product`

Contiene únicamente su constructor. Para crear un producto, se necesita el `default_desc_type` y el `desc`. En el constructor de `CustomTemplate` vemos que, cuando se crea un producto, `desc` contiene un objeto `Description`, pero en esta clase no se hace ninguna comprobación para garantizar que sea del tipo esperado.

Por otro lado, `Product` realiza un acceso dinámico a una propiedad utilizando `default_desc_type`:

```php
public $desc;

public function __construct($default_desc_type, $desc) {
    $this->desc = $desc->$default_desc_type;
}
```

Por ejemplo, si `default_desc_type` contiene `HTML_DESC`, la expresión:

```php
$desc->$default_desc_type;

```

equivale a:

```php
$desc->HTML_DESC;

```

En el funcionamiento normal, `desc` es un objeto `Description`, por lo que `HTML_DESC` existe y es una propiedad pública.
Sin embargo, si sustituimos `desc` por otro objeto, como `DefaultMap`, la propiedad solicitada podría no existir. En ese caso, PHP intentará acceder a la propiedad mediante el método mágico `__get()`. Esto último es lo que nos permite continuar con la cadena hasta llegar al callback.

### `Description`

Esta clase no parece contener nada que nos pueda servir para la ejecución del payload. Define las dos propiedades que `Product` espera encontrar:

```php
class Description {
    public $HTML_DESC;
    public $TEXT_DESC;

    public function __construct() {
        $this->HTML_DESC =
            '<p>This product is <blink>SUPER</blink> cool in html</p>';

        $this->TEXT_DESC =
            'This product is cool in text';
    }
}
```

## Explotación

Después de analizar las clases, podemos determinar el flujo que seguirá la cadena.
![Flujo del Gadget Chain](/assets/img/gadget-php/flowChart.png)

Nuestro objeto raíz será `CustomTemplate`, ya que su método `__wakeup()` permite iniciar automáticamente la cadena durante la deserialización.

Las propiedades que controlaremos serán:

- `default_desc_type` → el string `rm /home/carlos/morale.txt`
- `desc` → un objeto `DefaultMap` con el `callback` establecido como `shell_exec`

Para probar que nuestra teoría funciona, construimos la cookie a partir de la original, haciendo uso de CyberChef para codificarla a Base64 y posteriormente codificar a URL los caracteres especiales.
![Cookie codificada](/assets/img/gadget-php/payload.png)

Probamos a inyectar la cookie a través del navegador:
![Laboratorio resuelto](/assets/img/gadget-php/solved.png)

## Conclusión

Con este laboratorio he podido entender mejor cómo funciona una Gadget Chain en PHP y, sobre todo, cómo se pueden conectar diferentes clases y métodos para conseguir un flujo de ejecución que originalmente no estaba pensado para ello.

Al buscar una Gadget Chain, no es necesario que exista una única función vulnerable. Lo interesante está en encontrar diferentes funcionalidades de la aplicación que, conectadas entre sí, permitan llegar al comportamiento que buscamos.
