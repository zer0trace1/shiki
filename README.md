# SHIKI

**Turn techniques into context.**

SHIKI es una herramienta CLI centrada en la consulta de técnicas MITRE ATT&CK.  
En su versión actual, permite buscar una técnica concreta y mostrar su contexto principal: nombre, tácticas asociadas, plataformas y descripción.

## Características

- Consulta de técnicas MITRE ATT&CK por ID
- Soporte para técnicas y sub-técnicas:
  - `T1059`
  - `T1059.001`
- Obtención de nombre, tácticas y plataformas
- Descripción resumida en terminal
- Caché local del dataset ATT&CK para mejorar rendimiento

## Fuente utilizada

- **MITRE ATT&CK STIX 2.1**: dataset oficial de técnicas ATT&CK

## Requisitos

- Python 3.10+
- Entorno virtual recomendado

## Instalación

Clona el repositorio:

```bash
git clone git@github.com:TU_USUARIO/shiki.git
cd shiki
```

Crea y activa un entorno virtual:

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Windows PowerShell

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Instala las dependencias:

```bash
pip install -r requirements.txt
```

## Dependencias

El archivo `requirements.txt` debería contener:

```txt
typer
requests
rich
```

## Uso

### Mostrar versión

```bash
python shiki.py version
```

### Consultar una técnica

```bash
python shiki.py technique T1059
```

### Consultar una sub-técnica

```bash
python shiki.py technique T1059.001
```

## Ejemplo de salida

```text
SHIKI → analizando T1059

Technique ID: T1059
Nombre: Command and Scripting Interpreter
ATT&CK version: 17.1
Sub-technique: False
Plataformas: Linux, Windows, macOS
Tácticas: Execution
```

## Funcionamiento

SHIKI descarga el dataset oficial de MITRE ATT&CK y resuelve la técnica solicitada a partir de su identificador externo.

Para evitar descargas innecesarias en cada ejecución, guarda una copia en caché local.

## Limitaciones

- Actualmente solo soporta búsqueda por **ID de técnica**
- No incluye todavía mapeo con reglas Sigma
- No soporta aún salida en JSON
- Está centrada en la matriz **Enterprise ATT&CK**

## Roadmap

Versiones futuras de SHIKI podrían incluir:

- salida en formato JSON
- búsqueda por nombre o palabra clave
- mapeo ATT&CK ↔ Sigma
- búsqueda por táctica
- enriquecimiento con software o grupos asociados

## Estructura actual

```text
shiki/
├── shiki.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Licencia

MIT License.

## Autor

**Pablo Infante**  
Máster en Ciberseguridad y Ciberinteligencia
