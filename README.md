# Zorro Analyzer

Se instala desde Google Play. El enlace se pondrá aquí en cuanto esté publicada.

Zorro Analyzer es una aplicación para Android que sirve para saber si en un teléfono hay instalada alguna aplicación espía, lo que se conoce como stalkerware. Este tipo de programas se usan para leer los mensajes de otra persona, ver su ubicación o escuchar lo que pasa a su alrededor sin que lo sepa. Zorro Analyzer revisa las aplicaciones del teléfono, mira quién las firmó, qué permisos tienen y qué hacen, y lo compara con una base de datos de aplicaciones espía conocidas. Todo el análisis se hace en el propio teléfono y no se manda ningún dato del análisis a ningún servidor.

<p align="center"><img src="capturas/1-inicio.png" width="300" alt="Pantalla de inicio"></p>

Para empezar se abre la aplicación y se pulsa Iniciar análisis. Antes de nada la aplicación explica para qué necesita cada permiso y pregunta si se desea continuar. Seguidamente Android pide permiso para crear una VPN, se acepta y el análisis empieza solo. En la pantalla se van viendo las fases una a una y cuántas aplicaciones lleva revisadas.

<p align="center"><img src="capturas/2-aviso-vpn.png" width="300" alt="Aviso antes de crear la VPN"></p>

La parte de la red dura unos minutos. Durante ese tiempo se puede usar el teléfono con normalidad y lo recomendable es mandar algún mensaje, hacer una foto o abrir las aplicaciones de siempre. Así, si hay una aplicación espía, intentará enviar lo que ha recogido y Zorro Analyzer podrá verla.

<p align="center"><img src="capturas/3-analisis.png" width="300" alt="Análisis en curso"></p>

La VPN de Zorro Analyzer no es una VPN como las que se usan para navegar. Solo funciona en el teléfono y solo durante el análisis. Se usa para ver qué aplicaciones intentan conectarse a servidores que se sabe que pertenecen a programas espía. Por ella solo pasan esas conexiones y se cortan mientras dura el análisis, el resto del tráfico del teléfono no pasa por la VPN y no se envía ningún dato fuera del dispositivo. Cuando termina el análisis se apaga sola.

En la pantalla de inicio hay además dos permisos opcionales. El acceso a todos los archivos sirve para buscar carpetas ocultas y archivos de instalación de aplicaciones espía que se hayan quedado en el teléfono, y no se lee el contenido de las fotos ni de los documentos. El acceso de uso sirve para ver qué aplicaciones trabajan solas en segundo plano y cuántos datos envían. Sin estos permisos el análisis funciona igual, pero esas partes se quedan sin revisar y el informe lo indica.

Estos permisos se parecen a los que piden las aplicaciones espía, y es normal que eso genere dudas. Zorro Analyzer solo los usa para analizar y limpiar el teléfono, no tiene cuenta ni servidor propio y su código es abierto, por lo que cualquiera puede revisar lo que hace.

<p align="center"><img src="capturas/2-permiso.png" width="300" alt="Aviso antes de dar un permiso"></p>

Al terminar se pulsa Ver informe. Arriba aparece el resultado y debajo las aplicaciones encontradas, cada una con los motivos por los que aparece. Las que coinciden con la base de datos salen ya marcadas para borrar. Las que solo tienen un comportamiento parecido salen sin marcar, porque ahí pueden aparecer aplicaciones legítimas como un teclado o un gestor de contraseñas. Si se sabe que una aplicación es legítima y se descargó de un sitio seguro como Google Play, lo recomendable es no borrarla.

<p align="center"><img src="capturas/4-informe.png" width="300" alt="Informe con aplicaciones espía"></p>

Para quitar las aplicaciones marcadas se pulsa Eliminar seleccionadas. Antes de seguir la aplicación avisa de que quien controla esas aplicaciones va a dejar de recibir datos y puede darse cuenta. Si se cree que se puede conocer a esa persona lo recomendable es hacerlo en un lugar seguro, y si se cree que puede haber peligro se debe acudir a la policía. También es recomendable guardar antes el informe, porque los nombres de las aplicaciones y sus fechas de instalación sirven como prueba en una denuncia.

<p align="center"><img src="capturas/7-antes-de-eliminar.png" width="300" alt="Antes de eliminar"></p>

A continuación se elige cómo eliminarlas. La eliminación guiada abre cada pantalla de Ajustes y explica qué hay que pulsar, primero para quitar el permiso de administrador si lo tiene y después para desinstalarla. La eliminación automática lo hace todo sola, también con las aplicaciones que no se dejan quitar, pero necesita Android 11 o superior, estar conectado a una wifi y activar las Opciones de desarrollador. Zorro Analyzer explica cada paso y al terminar vuelve a apagar todo lo que encendió. Cuando acaba se repite el análisis para comprobar que no queda nada.

Para guardar el informe se pulsa Guardar informe en PDF firmado al final del informe. Android pregunta dónde guardarlo, por ejemplo en la carpeta Descargas, y desde ahí se puede abrir, compartir o imprimir con cualquier lector de PDF. El documento va firmado con una clave que se crea dentro del chip de seguridad del teléfono y que no puede salir de él. Junto a la firma va un certificado de Google que indica que la clave está en el hardware seguro del teléfono y qué aplicación la creó. Si hay conexión, se añade también un sello de tiempo oficial con la hora exacta. Si alguien cambia algo del documento, por pequeño que sea, la firma deja de ser válida, y eso es lo que le da valor como evidencia. La firma se puede comprobar con Adobe Acrobat Reader en el panel de firmas.

<p align="center"><img src="capturas/6-final-informe.png" width="300" alt="Guardar informe en PDF firmado"></p>

Cada análisis se guarda también dentro de la aplicación, en una carpeta privada que solo puede leer Zorro Analyzer. Los informes aparecen en la pantalla de inicio, en Informes guardados, ordenados por fecha, y se abren tocándolos. Así no se pierde el informe aunque se salga de la aplicación o se vaya a Ajustes. Cuando ya no se necesiten se pulsa Limpiar informes. Esto los quita de la aplicación, pero los PDF que se hayan guardado siguen en su carpeta. Para cerrar un informe y volver al inicio se pulsa Finalizar análisis.

<p align="center"><img src="capturas/8-informes-guardados.png" width="300" alt="Informes guardados"></p>

Finalmente, cuando ya no se necesite la aplicación se puede desinstalar desde la propia aplicación, con Desinstalar Zorro Analyzer al final de la pantalla de inicio. La aplicación explica lo que va a pasar y después Android pide confirmarlo. Al desinstalarla se retiran todos sus permisos y se borran todos sus archivos, también los informes guardados dentro de ella. No queda nada de Zorro Analyzer en el teléfono, solo los informes en PDF que se hayan guardado en la carpeta de Descargas o donde se eligiera. Si se usó la eliminación automática, en las Opciones de desarrollador queda el nombre de Zorro Analyzer en la lista de dispositivos vinculados. Esa entrada ya no sirve para nada y se puede quitar con Olvidar.

<p align="center"><img src="capturas/9-desinstalar.png" width="300" alt="Desinstalar Zorro Analyzer"></p>

La política de privacidad está en [PRIVACIDAD.md](PRIVACIDAD.md).

Zorro Analyzer es software libre con licencia GPL versión 3 o posterior, que está en el archivo LICENSE. En este repositorio está el código necesario para compilar la aplicación. Las piezas de otros proyectos que lleva dentro mantienen su propia licencia y se citan en THIRD-PARTY-NOTICES.txt, y los indicadores de Maltrail Trails tienen además su licencia aparte en datos-trails/trails/LICENSE.md.
