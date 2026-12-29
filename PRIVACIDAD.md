# Política de privacidad de Zorro Analyzer

Zorro Analyzer es una aplicación para Android que sirve para saber si en un teléfono hay instalada alguna aplicación espía. Todo el análisis se hace en el propio teléfono y el desarrollador no recibe ni guarda ningún dato de las personas que la usan. No hay cuentas, ni registro, ni publicidad, ni analíticas, ni informes de errores automáticos.

Para hacer el análisis la aplicación lee la lista de aplicaciones instaladas, quién las firmó, los permisos que tienen y los servicios que tienen activos. Si la persona da los permisos opcionales, también busca carpetas ocultas y archivos de instalación en el almacenamiento, sin abrir el contenido de las fotos ni de los documentos, y mira qué aplicaciones trabajan solas en segundo plano y cuántos datos envían. Todo esto se compara en el teléfono con una base de datos de aplicaciones espía conocidas y no sale del dispositivo.

Durante el análisis se crea una VPN que solo funciona dentro del teléfono y solo durante unos minutos. Se usa para ver qué aplicaciones intentan conectarse a servidores que pertenecen a programas espía. Por la VPN solo pasan las consultas de nombres y las conexiones a esos servidores. Las consultas siguen yendo al mismo servidor que usaría el teléfono sin la VPN, las conexiones a servidores espía se cortan mientras dura el análisis y el resto del tráfico no pasa por ella. No se envía ningún dato a Zorro Analyzer ni a nadie más. Cuando termina el análisis la VPN se cierra.

Cada informe se guarda en una carpeta privada de la aplicación que solo puede leer Zorro Analyzer y que no entra en las copias de seguridad. La persona puede borrar estos informes cuando quiera con la opción Limpiar informes. Si decide guardar un informe en PDF, Android le pregunta dónde guardarlo y el archivo se queda en esa carpeta del teléfono.

La aplicación se conecta a internet solo para tres cosas. La primera es descargar las listas públicas de aplicaciones espía de los proyectos Echap y Maltrail Trails desde GitHub. La segunda es consultar la hora oficial al Real Instituto y Observatorio de la Armada, para que el informe lleve la hora correcta. La tercera, solo cuando se guarda el informe en PDF, es pedir un sello de tiempo a una autoridad de sellado, a la que se envía únicamente una huella del documento y no el documento. En ninguna de las tres se envía información de la persona ni del teléfono.

La eliminación automática es opcional. Si la persona la elige, la aplicación usa la depuración inalámbrica de Android para conectarse a su propio teléfono y quitar las aplicaciones que se hayan marcado. Esa conexión no sale del teléfono y la clave que se usa se crea en memoria y se pierde al terminar.

Al desinstalar Zorro Analyzer, Android retira todos sus permisos y borra todos sus archivos, también los informes guardados dentro de la aplicación. Solo se quedan los informes en PDF que la persona haya guardado en su carpeta.

Zorro Analyzer no está pensada para menores de 13 años y no recoge datos de nadie. Si esta política cambia se publicará aquí mismo con su fecha, y para cualquier duda se puede escribir a zil00g@protonmail.com.

Última actualización: 28 de diciembre de 2026.
