import subprocess
import threading
import sys
import customtkinter as ctk

# Configuración del tema visual
ctk.set_appearance_mode("System")
ctk.set_default_color_theme("blue")

class PathPingZenGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        # Variables de control de procesos y entorno
        self.pathping_thread = None
        self.proceso_pathping = None
        self.es_windows = sys.platform.startswith("win")

        # Configuración de la ventana principal
        self.title("PathPing Zen GUI - Análisis de Nodos Pro")
        self.minsize(850, 600)

        # Maximizado automático tras renderizado seguro
        if self.es_windows:
            self.after(100, lambda: self.state("zoomed"))
        else:
            try:
                self.after(100, lambda: self.attributes("-zoomed", True))
            except Exception:
                self.after(100, lambda: self.state("zoomed"))

        # --- DECLARACIÓN DE VARIABLES PARA LOS 7 PARAMETROS ---
        self.var_no_resolve = ctk.BooleanVar(value=False)       # 1. Sin DNS (-n)
        self.var_timeout = ctk.BooleanVar(value=False)          # 2. Timeout ms (-w)
        self.var_max_hops = ctk.BooleanVar(value=False)         # 3. Saltos (-h)
        self.var_num_queries = ctk.BooleanVar(value=False)      # 4. Paquetes por nodo (-q)
        self.var_period = ctk.BooleanVar(value=False)           # 5. Tiempo entre paquetes ms (-p)
        self.var_interface = ctk.BooleanVar(value=False)        # 6. Interfaz / IP Origen (-g)
        self.var_ip_version = ctk.StringVar(value="auto")       # 7. Forzar IPv6 (-6) / IPv4 (-4)

        # --- TRAZADO DE CAMBIOS (Actualización instantánea Zenmap) ---
        self.var_no_resolve.trace_add("write", lambda *args: self.actualizar_vista_comando())
        self.var_timeout.trace_add("write", lambda *args: self.actualizar_vista_comando())
        self.var_max_hops.trace_add("write", lambda *args: self.actualizar_vista_comando())
        self.var_num_queries.trace_add("write", lambda *args: self.actualizar_vista_comando())
        self.var_period.trace_add("write", lambda *args: self.actualizar_vista_comando())
        self.var_interface.trace_add("write", lambda *args: self.actualizar_vista_comando())
        self.var_ip_version.trace_add("write", lambda *args: self.actualizar_vista_comando())

        # --- DISEÑO DE LA INTERFAZ ---
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # PANEL SUPERIOR: Entrada de Host y Botón Principal (0. Uso básico)
        self.frame_top = ctk.CTkFrame(self, corner_radius=10)
        self.frame_top.grid(row=0, column=0, columnspan=2, padx=20, pady=(20, 10), sticky="nsew")
        
        self.lbl_target = ctk.CTkLabel(self.frame_top, text="Host / IP de Destino:", font=ctk.CTkFont(size=14, weight="bold"))
        self.lbl_target.pack(side="left", padx=15, pady=15)
        
        self.entry_target = ctk.CTkEntry(self.frame_top, placeholder_text="ej. google.com o 1.1.1.1", width=250)
        self.entry_target.pack(side="left", padx=10, pady=15)
        self.entry_target.bind("<KeyRelease>", lambda event: self.actualizar_vista_comando())
        
        self.btn_start = ctk.CTkButton(self.frame_top, text="Analizar Ruta (PathPing)", fg_color="#2fa572", hover_color="#107c41", font=ctk.CTkFont(weight="bold"), command=self.action_pathping_toggle)
        self.btn_start.pack(side="right", padx=15, pady=15)

        # PANEL IZQUIERDO: Formulario con todas las opciones pedidas
        self.frame_options = ctk.CTkScrollableFrame(self, width=310, label_text="Opciones Avanzadas")
        self.frame_options.grid(row=1, column=0, padx=(20, 10), pady=10, sticky="nsew")
        
        # 1. Usar pathping sin dns (-n)
        self.chk_resolve = ctk.CTkCheckBox(self.frame_options, text="No resolver IP a nombres", variable=self.var_no_resolve)
        self.chk_resolve.pack(anchor="w", padx=5, pady=8)

        # 2. Establecer el timeout en pathping (-w)
        self.frame_timeout = ctk.CTkFrame(self.frame_options, fg_color="transparent")
        self.frame_timeout.pack(anchor="w", padx=5, pady=5)
        self.chk_timeout = ctk.CTkCheckBox(self.frame_timeout, text="Timeout (ms):", variable=self.var_timeout, command=self.toggle_inputs_state)
        self.chk_timeout.pack(side="left")
        self.entry_timeout = ctk.CTkEntry(self.frame_timeout, width=70, placeholder_text="3000")
        self.entry_timeout.configure(state="disabled")
        self.entry_timeout.pack(side="left", padx=10)
        self.entry_timeout.bind("<KeyRelease>", lambda event: self.actualizar_vista_comando())

        # 3. Establecer los saltos en pathping (-h)
        self.frame_hops = ctk.CTkFrame(self.frame_options, fg_color="transparent")
        self.frame_hops.pack(anchor="w", padx=5, pady=5)
        self.chk_hops = ctk.CTkCheckBox(self.frame_hops, text="Máximo saltos:", variable=self.var_max_hops, command=self.toggle_inputs_state)
        self.chk_hops.pack(side="left")
        self.entry_hops = ctk.CTkEntry(self.frame_hops, width=60, placeholder_text="30")
        self.entry_hops.configure(state="disabled")
        self.entry_hops.pack(side="left", padx=10)
        self.entry_hops.bind("<KeyRelease>", lambda event: self.actualizar_vista_comando())

        # 4. Establecer los paquetes en pathping (-q)
        self.frame_queries = ctk.CTkFrame(self.frame_options, fg_color="transparent")
        self.frame_queries.pack(anchor="w", padx=5, pady=5)
        self.chk_queries = ctk.CTkCheckBox(self.frame_queries, text="Paquetes por nodo:", variable=self.var_num_queries, command=self.toggle_inputs_state)
        self.chk_queries.pack(side="left")
        self.entry_queries = ctk.CTkEntry(self.frame_queries, width=60, placeholder_text="100")
        self.entry_queries.configure(state="disabled")
        self.entry_queries.pack(side="left", padx=10)
        self.entry_queries.bind("<KeyRelease>", lambda event: self.actualizar_vista_comando())

        # 5. Establecer el tiempo entre paquetes en pathping (-p)
        self.frame_period = ctk.CTkFrame(self.frame_options, fg_color="transparent")
        self.frame_period.pack(anchor="w", padx=5, pady=5)
        self.chk_period = ctk.CTkCheckBox(self.frame_period, text="Pausa entre pings (ms):", variable=self.var_period, command=self.toggle_inputs_state)
        self.chk_period.pack(side="left")
        self.entry_period = ctk.CTkEntry(self.frame_period, width=70, placeholder_text="250")
        self.entry_period.configure(state="disabled")
        self.entry_period.pack(side="left", padx=10)
        self.entry_period.bind("<KeyRelease>", lambda event: self.actualizar_vista_comando())

        # 6. Como establecer la interfaz / ruta de origen (-g)
        self.frame_interface = ctk.CTkFrame(self.frame_options, fg_color="transparent")
        self.frame_interface.pack(anchor="w", padx=5, pady=5)
        self.chk_interface = ctk.CTkCheckBox(self.frame_interface, text="Lista de rutas / IP:", variable=self.var_interface, command=self.toggle_inputs_state)
        self.chk_interface.pack(side="left")
        self.entry_interface = ctk.CTkEntry(self.frame_interface, width=110, placeholder_text="ej. 192.168.1.1")
        self.entry_interface.configure(state="disabled")
        self.entry_interface.pack(side="left", padx=10)
        self.entry_interface.bind("<KeyRelease>", lambda event: self.actualizar_vista_comando())

        # 7. Usar ipv6 o ipv4 en pathping (-4 / -6)
        self.lbl_ip = ctk.CTkLabel(self.frame_options, text="Versión IP de Red:", font=ctk.CTkFont(weight="bold"))
        self.lbl_ip.pack(anchor="w", padx=5, pady=(15, 5))
        
        self.rad_ip_auto = ctk.CTkRadioButton(self.frame_options, text="Automático", variable=self.var_ip_version, value="auto")
        self.rad_ip_auto.pack(anchor="w", padx=10, pady=4)
        self.rad_ip_v4 = ctk.CTkRadioButton(self.frame_options, text="Forzar IPv4 (-4)", variable=self.var_ip_version, value="4")
        self.rad_ip_v4.pack(anchor="w", padx=10, pady=4)
        self.rad_ip_v6 = ctk.CTkRadioButton(self.frame_options, text="Forzar IPv6 (-6)", variable=self.var_ip_version, value="6")
        self.rad_ip_v6.pack(anchor="w", padx=10, pady=4)

        # PANEL DERECHO: Terminal de Salida
        self.frame_output = ctk.CTkFrame(self, corner_radius=10)
        self.frame_output.grid(row=1, column=1, padx=(10, 20), pady=10, sticky="nsew")
        
        self.txt_output = ctk.CTkTextbox(self.frame_output, font=ctk.CTkFont(family="Courier", size=12))
        self.txt_output.pack(fill="both", expand=True, padx=10, pady=10)

        # PANEL INFERIOR (RECOMENDACIÓN ZENMAP): Muestra el comando efectivo
        self.frame_zenmap = ctk.CTkFrame(self, height=50, corner_radius=10, fg_color="#1a1a1a" if ctk.get_appearance_mode() == "Dark" else "#e0e0e0")
        self.frame_zenmap.grid(row=2, column=0, columnspan=2, padx=20, pady=(10, 20), sticky="nsew")
        
        os_detectado = "Windows [pathping]" if self.es_windows else "Linux Alternativo [mtr]"
        self.lbl_zenmap_title = ctk.CTkLabel(self.frame_zenmap, text=f"Comando Zen-Efectivo ({os_detectado}):", font=ctk.CTkFont(size=11, weight="bold", family="Courier"))
        self.lbl_zenmap_title.pack(side="left", padx=15, pady=10)
        
        self.lbl_comando_real = ctk.CTkLabel(self.frame_zenmap, text="pathping", text_color="#3a9ad9", font=ctk.CTkFont(size=12, family="Courier", weight="bold"))
        self.lbl_comando_real.pack(side="left", fill="x", expand=True, anchor="w", padx=5)

        self.actualizar_vista_comando()

    # --- GESTIÓN DE COMPORTAMIENTO DE INTERFAZ ---

    def toggle_inputs_state(self):
        self.entry_timeout.configure(state="normal" if self.var_timeout.get() else "disabled")
        self.entry_hops.configure(state="normal" if self.var_max_hops.get() else "disabled")
        self.entry_queries.configure(state="normal" if self.var_num_queries.get() else "disabled")
        self.entry_period.configure(state="normal" if self.var_period.get() else "disabled")
        self.entry_interface.configure(state="normal" if self.var_interface.get() else "disabled")
        self.actualizar_vista_comando()

    # --- MATEADOR ESTRICTO DE OPCIONES PATHPING ---

    def construir_comando(self):
        target = self.entry_target.get().strip()
        host = target if target else "[Host/IP]"
        
        if self.es_windows:
            comando = ["pathping"]
            # 1. Sin DNS
            if self.var_no_resolve.get(): comando.append("-n")
            # 2. Timeout ms
            if self.var_timeout.get() and self.entry_timeout.get(): comando.extend(["-w", self.entry_timeout.get()])
            # 3. Saltos máximos
            if self.var_max_hops.get() and self.entry_hops.get(): comando.extend(["-h", self.entry_hops.get()])
            # 4. Número de paquetes (consultas por nodo)
            if self.var_num_queries.get() and self.entry_queries.get(): comando.extend(["-q", self.entry_queries.get()])
            # 5. Periodo / Tiempo entre paquetes ms
            if self.var_period.get() and self.entry_period.get(): comando.extend(["-p", self.entry_period.get()])
            # 6. Interfaz / Lista de rutas origen libres
            if self.var_interface.get() and self.entry_interface.get(): comando.extend(["-g", self.entry_interface.get()])
            # 7. Forzar IPv4 o IPv6
            if self.var_ip_version.get() == "4": comando.append("-4")
            elif self.var_ip_version.get() == "6": comando.append("-6")
        else:
            # Equivalente en Linux (MTR) por si acaso ejecutas fuera de Windows
            comando = ["mtr", "-r"]
            if self.var_no_resolve.get(): comando.append("-n")
            if self.var_max_hops.get() and self.entry_hops.get(): comando.extend(["-m", self.entry_hops.get()])
            if self.var_num_queries.get() and self.entry_queries.get(): comando.extend(["-c", self.entry_queries.get()])
            if self.var_period.get() and self.entry_period.get():
                try:
                    segundos = str(int(self.entry_period.get()) / 1000)
                    comando.extend(["-i", segundos])
                except ValueError: pass
            if self.var_ip_version.get() == "4": comando.append("-4")
            elif self.var_ip_version.get() == "6": comando.append("-6")

        comando.append(host)
        return comando

    def actualizar_vista_comando(self):
        cmd_lista = self.construir_comando()
        self.lbl_comando_real.configure(text=" ".join(cmd_lista))

    # --- EJECUCIÓN CON MULTIHILO ---

    def action_pathping_toggle(self):
        if self.pathping_thread and self.pathping_thread.is_alive():
            self.detener_pathping()
        else:
            self.iniciar_pathping()

    def iniciar_pathping(self):
        target = self.entry_target.get().strip()
        if not target:
            self.txt_output.delete("1.0", "end")
            self.txt_output.insert("end", "⚠️ Error: Introduce una dirección IP o host válido.\n")
            return

        self.txt_output.delete("1.0", "end")
        self.btn_start.configure(text="Detener Análisis", fg_color="#d32f2f", hover_color="#9a0007")
        
        self.pathping_thread = threading.Thread(target=self.ejecutar_pathping_subproceso, daemon=True)
        self.pathping_thread.start()

    def detener_pathping(self):
        if self.proceso_pathping:
            self.proceso_pathping.terminate()
        self.btn_start.configure(text="Analizar Ruta (PathPing)", fg_color="#2fa572", hover_color="#107c41")

    def ejecutar_pathping_subproceso(self):
        comando = self.construir_comando()
        if "[Host/IP]" in comando: return

        try:
            self.proceso_pathping = subprocess.Popen(
                comando,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                universal_newlines=True,
                creationflags=subprocess.CREATE_NO_WINDOW if self.es_windows else 0
            )

            # Pathping calcula estadísticas y puede tardar varios minutos en escupir datos,
            # vaciamos el búfer línea a línea inmediatamente.
            for linea in self.proceso_pathping.stdout:
                self.txt_output.insert("end", linea)
                self.txt_output.see("end")

            self.proceso_pathping.stdout.close()
            self.proceso_pathping.wait()

        except Exception as e:
            self.txt_output.insert("end", f"\n❌ Error de ejecución: {str(e)}\n")
        
        finally:
            self.after(0, lambda: self.btn_start.configure(text="Analizar Ruta (PathPing)", fg_color="#2fa572", hover_color="#107c41"))

if __name__ == "__main__":
    app = PathPingZenGUI()
    app.mainloop()
