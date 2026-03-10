"""
gui.py

Tkinter tabanli arayuz.
"""

import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

from src.email_parser import EmailParser
from src.phishing_detector import PhishingDetector


class PhishingGUI:

    def __init__(self, root):
        self.root = root
        self.root.title("Phishing Email Detection Tool")
        self.root.geometry("1180x860")
        self.root.minsize(1020, 760)

        self.colors = {
            "bg": "#f4efe5",
            "panel": "#fffaf1",
            "panel_alt": "#f8f2e8",
            "line": "#dccfb8",
            "text": "#172b36",
            "muted": "#5c6b73",
            "title": "#0f3d3e",
            "primary": "#146c72",
            "primary_hover": "#0f595f",
            "danger": "#b85042",
            "danger_hover": "#963f34",
            "safe": "#2d7d46",
            "spam": "#d47b2c",
            "suspicious": "#c49a1a",
            "phishing": "#b63e36",
            "meter_bg": "#e9dfcd",
            "result_bg": "#fffdf8",
            "input_bg": "#fffdf9",
        }

        self.root.configure(bg=self.colors["bg"])

        self.analysis_running = False
        self.loaded_file_path = ""
        self.current_score = 0
        self.current_classification = "SAFE"
        self.current_meter_color = self.colors["line"]

        self.create_widgets()
        self.reset_result_state()

    def create_card(self, parent, title=None, subtitle=None):
        card = tk.Frame(
            parent,
            bg=self.colors["panel"],
            bd=1,
            highlightthickness=1,
            highlightbackground=self.colors["line"],
            highlightcolor=self.colors["line"],
        )

        if title:
            title_label = tk.Label(
                card,
                text=title,
                font=("Georgia", 14, "bold"),
                bg=self.colors["panel"],
                fg=self.colors["title"],
            )
            title_label.pack(anchor="w", padx=18, pady=(16, 2))

        if subtitle:
            subtitle_label = tk.Label(
                card,
                text=subtitle,
                font=("Trebuchet MS", 9),
                bg=self.colors["panel"],
                fg=self.colors["muted"],
            )
            subtitle_label.pack(anchor="w", padx=18, pady=(0, 12))

        return card

    def style_text_widget(self, widget):
        widget.configure(
            bg=self.colors["input_bg"],
            fg=self.colors["text"],
            insertbackground=self.colors["text"],
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground=self.colors["line"],
            highlightcolor=self.colors["primary"],
            padx=10,
            pady=10,
            selectbackground="#c9dedf",
        )

    def style_button(self, button, base_color, hover_color, text_color):
        button.configure(
            bg=base_color,
            fg=text_color,
            activebackground=hover_color,
            activeforeground=text_color,
        )
        button.bind("<Enter>", lambda _event: button.configure(bg=hover_color))
        button.bind("<Leave>", lambda _event: button.configure(bg=base_color))

    def create_widgets(self):
        shell = tk.Frame(self.root, bg=self.colors["bg"])
        shell.pack(fill="both", expand=True, padx=18, pady=18)
        shell.grid_columnconfigure(0, weight=3)
        shell.grid_columnconfigure(1, weight=2)
        shell.grid_rowconfigure(2, weight=1)

        hero = tk.Frame(shell, bg=self.colors["title"], padx=24, pady=20)
        hero.grid(row=0, column=0, columnspan=2, sticky="ew")

        hero_title = tk.Label(
            hero,
            text="Phishing Email Detection Tool",
            font=("Georgia", 24, "bold"),
            bg=self.colors["title"],
            fg="#f8f3e7",
        )
        hero_title.pack(anchor="w")

        hero_subtitle = tk.Label(
            hero,
            text="Header, body ve baglantilari birlikte inceleyip mesaji yorumlanabilir bir risk skoruna donusturur.",
            font=("Trebuchet MS", 10),
            bg=self.colors["title"],
            fg="#d7e6e0",
        )
        hero_subtitle.pack(anchor="w", pady=(6, 0))

        toolbar = self.create_card(
            shell,
            title="Kontrol Paneli",
            subtitle="Profil sec, dosya yukle ve analizi calistir.",
        )
        toolbar.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(16, 16))

        controls = tk.Frame(toolbar, bg=self.colors["panel"])
        controls.pack(fill="x", padx=18, pady=(0, 16))

        profile_label = tk.Label(
            controls,
            text="Analiz Profili",
            font=("Trebuchet MS", 10, "bold"),
            bg=self.colors["panel"],
            fg=self.colors["text"],
        )
        profile_label.grid(row=0, column=0, sticky="w")

        self.profile_var = tk.StringVar(value="balanced")
        profile_options = PhishingDetector.available_profiles()
        self.profile_menu = tk.OptionMenu(controls, self.profile_var, *profile_options)
        self.profile_menu.configure(
            width=12,
            font=("Trebuchet MS", 10),
            bg=self.colors["panel_alt"],
            fg=self.colors["text"],
            activebackground=self.colors["panel_alt"],
            activeforeground=self.colors["text"],
            highlightthickness=0,
            bd=0,
        )
        self.profile_menu["menu"].configure(
            bg=self.colors["panel"],
            fg=self.colors["text"],
            activebackground=self.colors["panel_alt"],
            activeforeground=self.colors["text"],
            bd=0,
        )
        self.profile_menu.grid(row=1, column=0, sticky="w", pady=(6, 0))

        hint_label = tk.Label(
            controls,
            text="balanced: daha az yanlis alarm | strict: daha agresif tarama",
            font=("Trebuchet MS", 9),
            bg=self.colors["panel"],
            fg=self.colors["muted"],
        )
        hint_label.grid(row=0, column=1, columnspan=3, sticky="w", padx=(18, 0))

        self.file_label = tk.Label(
            controls,
            text="Yuklenen dosya: henuz secilmedi",
            font=("Trebuchet MS", 9),
            bg=self.colors["panel"],
            fg=self.colors["muted"],
        )
        self.file_label.grid(row=1, column=1, columnspan=3, sticky="w", padx=(18, 0), pady=(6, 0))

        self.load_button = tk.Button(
            controls,
            text="Mail Dosyasi Yukle (.eml)",
            command=self.load_email_file,
            width=24,
            font=("Trebuchet MS", 10, "bold"),
            relief="flat",
            bd=0,
            padx=12,
            pady=10,
            cursor="hand2",
        )
        self.load_button.grid(row=0, column=4, rowspan=2, sticky="e", padx=(18, 10))
        self.style_button(
            self.load_button,
            self.colors["panel_alt"],
            "#efe3cf",
            self.colors["text"],
        )

        self.analyze_button = tk.Button(
            controls,
            text="Analiz Et",
            command=self.analyze_email,
            width=16,
            font=("Trebuchet MS", 10, "bold"),
            relief="flat",
            bd=0,
            padx=12,
            pady=10,
            cursor="hand2",
        )
        self.analyze_button.grid(row=0, column=5, rowspan=2, sticky="e", padx=(0, 10))
        self.style_button(
            self.analyze_button,
            self.colors["primary"],
            self.colors["primary_hover"],
            "white",
        )

        self.clear_button = tk.Button(
            controls,
            text="Temizle",
            command=self.clear_fields,
            width=16,
            font=("Trebuchet MS", 10, "bold"),
            relief="flat",
            bd=0,
            padx=12,
            pady=10,
            cursor="hand2",
        )
        self.clear_button.grid(row=0, column=6, rowspan=2, sticky="e")
        self.style_button(
            self.clear_button,
            self.colors["danger"],
            self.colors["danger_hover"],
            "white",
        )

        controls.grid_columnconfigure(3, weight=1)

        input_column = tk.Frame(shell, bg=self.colors["bg"])
        input_column.grid(row=2, column=0, sticky="nsew", padx=(0, 10))
        input_column.grid_rowconfigure(1, weight=1)
        input_column.grid_columnconfigure(0, weight=1)

        header_card = self.create_card(
            input_column,
            title="Email Header",
            subtitle="SPF, DKIM, DMARC ve iletim izleri bu alanda incelenir.",
        )
        header_card.grid(row=0, column=0, sticky="nsew", pady=(0, 10))

        self.header_box = scrolledtext.ScrolledText(
            header_card,
            height=10,
            font=("Consolas", 10),
            wrap=tk.WORD,
        )
        self.style_text_widget(self.header_box)
        self.header_box.pack(fill="both", expand=True, padx=18, pady=(0, 18))

        body_card = self.create_card(
            input_column,
            title="Email Icerigi",
            subtitle="Govde metni, HTML icerigi ve gorunen baglantilar burada analiz edilir.",
        )
        body_card.grid(row=1, column=0, sticky="nsew")

        self.body_box = scrolledtext.ScrolledText(
            body_card,
            height=18,
            font=("Consolas", 10),
            wrap=tk.WORD,
        )
        self.style_text_widget(self.body_box)
        self.body_box.pack(fill="both", expand=True, padx=18, pady=(0, 18))

        output_column = tk.Frame(shell, bg=self.colors["bg"])
        output_column.grid(row=2, column=1, sticky="nsew")
        output_column.grid_rowconfigure(1, weight=1)
        output_column.grid_columnconfigure(0, weight=1)

        meter_card = self.create_card(
            output_column,
            title="Risk Durumu",
            subtitle="Skor, profil secimine gore yorumlanir ve renkli olarak gosterilir.",
        )
        meter_card.grid(row=0, column=0, sticky="ew", pady=(0, 10))

        self.risk_badge = tk.Label(
            meter_card,
            text="ANALIZ BEKLENIYOR",
            font=("Trebuchet MS", 10, "bold"),
            bg=self.colors["panel_alt"],
            fg=self.colors["muted"],
            padx=12,
            pady=8,
        )
        self.risk_badge.pack(anchor="w", padx=18, pady=(0, 12))

        self.risk_canvas = tk.Canvas(
            meter_card,
            height=30,
            bg=self.colors["panel"],
            relief="flat",
            bd=0,
            highlightthickness=0,
        )
        self.risk_canvas.pack(fill="x", padx=18)
        self.risk_canvas.bind("<Configure>", self.redraw_meter)

        self.risk_label = tk.Label(
            meter_card,
            text="Durum: Henuz analiz yapilmadi",
            font=("Trebuchet MS", 12, "bold"),
            bg=self.colors["panel"],
            fg=self.colors["text"],
        )
        self.risk_label.pack(anchor="w", padx=18, pady=(14, 2))

        self.risk_score_label = tk.Label(
            meter_card,
            text="Skor: 0 / 100",
            font=("Trebuchet MS", 10),
            bg=self.colors["panel"],
            fg=self.colors["muted"],
        )
        self.risk_score_label.pack(anchor="w", padx=18, pady=(0, 16))

        result_card = self.create_card(
            output_column,
            title="Analiz Sonucu",
            subtitle="Bulgular bu panelde metin olarak listelenir.",
        )
        result_card.grid(row=1, column=0, sticky="nsew")

        self.result_box = scrolledtext.ScrolledText(
            result_card,
            font=("Consolas", 10),
            wrap=tk.WORD,
            bg=self.colors["result_bg"],
            fg=self.colors["text"],
            insertbackground=self.colors["text"],
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground=self.colors["line"],
            highlightcolor=self.colors["primary"],
            padx=10,
            pady=10,
        )
        self.result_box.pack(fill="both", expand=True, padx=18, pady=(0, 18))
        self.result_box.config(state=tk.DISABLED)

    def load_email_file(self):
        file_path = filedialog.askopenfilename(
            title="Bir .eml dosyasi secin",
            filetypes=[("Email Files", "*.eml")],
        )

        if not file_path:
            return

        try:
            parser = EmailParser(file_path)
            parser.parse_email()

            header_text = parser.get_headers()
            body_text = parser.get_body()

            self.header_box.delete("1.0", tk.END)
            self.header_box.insert(tk.END, header_text)

            self.body_box.delete("1.0", tk.END)
            self.body_box.insert(tk.END, body_text)

            self.loaded_file_path = file_path
            self.file_label.config(text=f"Yuklenen dosya: {file_path}")
            messagebox.showinfo("Bilgi", ".eml dosyasi basariyla yuklendi.")
        except Exception as e:
            messagebox.showerror("Hata", f"Mail dosyasi yuklenemedi:\n{e}")

    def draw_meter(self, score, color):
        self.current_score = max(0, min(100, score))
        self.current_meter_color = color

        visual_score = self.current_score
        display_score = self.current_score
        self.risk_canvas.delete("all")

        canvas_width = max(self.risk_canvas.winfo_width(), 60)
        meter_height = 30
        fill_width = int((visual_score / 100) * canvas_width)

        self.risk_canvas.create_rectangle(
            0,
            0,
            canvas_width,
            meter_height,
            fill=self.colors["meter_bg"],
            outline="",
        )
        self.risk_canvas.create_rectangle(
            0,
            0,
            fill_width,
            meter_height,
            fill=color,
            outline="",
        )
        self.risk_canvas.create_text(
            canvas_width // 2,
            meter_height // 2,
            text=f"{display_score} / 100",
            fill="#fffaf1" if display_score >= 35 else self.colors["text"],
            font=("Trebuchet MS", 10, "bold"),
        )

    def redraw_meter(self, _event=None):
        self.draw_meter(self.current_score, self.current_meter_color)

    def update_risk_meter(self, score, classification):
        self.current_classification = classification

        if classification == "SAFE":
            color = self.colors["safe"]
            label_text = "Durum: SAFE"
            badge_text = "DUSUK RISK"
        elif classification == "SPAM":
            color = self.colors["spam"]
            label_text = "Durum: SPAM"
            badge_text = "ISTENMEYEN ILETI"
        elif classification == "SUSPICIOUS":
            color = self.colors["suspicious"]
            label_text = "Durum: SUSPICIOUS"
            badge_text = "INCELEME GEREKLI"
        else:
            color = self.colors["phishing"]
            label_text = "Durum: PHISHING"
            badge_text = "YUKSEK RISK"

        self.draw_meter(score, color)
        self.risk_label.config(text=label_text, fg=color)
        self.risk_score_label.config(text=f"Skor: {score} / 100")
        self.risk_badge.config(
            text=badge_text,
            bg=color,
            fg="white",
        )

    def set_busy_state(self, is_busy):
        self.analysis_running = is_busy

        if is_busy:
            self.analyze_button.config(state=tk.DISABLED, text="Analiz Ediliyor...")
            self.clear_button.config(state=tk.DISABLED)
            self.load_button.config(state=tk.DISABLED)
            self.profile_menu.config(state=tk.DISABLED)
            self.risk_label.config(text="Durum: Analiz yapiliyor...", fg=self.colors["primary"])
            self.risk_badge.config(
                text="ISLENIYOR",
                bg=self.colors["primary"],
                fg="white",
            )
        else:
            self.analyze_button.config(state=tk.NORMAL, text="Analiz Et")
            self.clear_button.config(state=tk.NORMAL)
            self.load_button.config(state=tk.NORMAL)
            self.profile_menu.config(state=tk.NORMAL)

    def analyze_email(self):
        if self.analysis_running:
            return

        header_text = self.header_box.get("1.0", tk.END).strip()
        email_text = self.body_box.get("1.0", tk.END).strip()
        selected_profile = self.profile_var.get().strip().lower()

        if not email_text:
            messagebox.showwarning("Uyari", "Lutfen email icerigini giriniz.")
            return

        self.set_busy_state(True)
        self.draw_meter(0, self.colors["primary"])

        worker = threading.Thread(
            target=self.run_analysis_worker,
            args=(email_text, header_text, selected_profile),
            daemon=True,
        )
        worker.start()

    def run_analysis_worker(self, email_text, header_text, profile):
        try:
            detector = PhishingDetector(
                email_text,
                header_text,
                enable_domain_age=False,
                enable_phishtank=True,
                enable_redirect_check=False,
                profile=profile,
            )

            result = detector.analyze()
            summary = detector.get_summary_text(result)
            self.root.after(0, self.on_analysis_complete, result, summary)
        except Exception as e:
            self.root.after(0, self.on_analysis_error, str(e))

    def set_result_text(self, text):
        self.result_box.config(state=tk.NORMAL)
        self.result_box.delete("1.0", tk.END)
        self.result_box.insert(tk.END, text)
        self.result_box.config(state=tk.DISABLED)

    def on_analysis_complete(self, result, summary):
        self.set_result_text(summary)
        self.update_risk_meter(result["score"], result["classification"])
        self.set_busy_state(False)

    def on_analysis_error(self, error_message):
        self.set_result_text("")
        self.reset_result_state()
        self.set_busy_state(False)
        messagebox.showerror("Hata", f"Analiz sirasinda bir hata olustu:\n{error_message}")

    def reset_result_state(self):
        self.current_classification = "SAFE"
        self.draw_meter(0, self.colors["line"])
        self.risk_badge.config(
            text="ANALIZ BEKLENIYOR",
            bg=self.colors["panel_alt"],
            fg=self.colors["muted"],
        )
        self.risk_label.config(
            text="Durum: Henuz analiz yapilmadi",
            fg=self.colors["text"],
        )
        self.risk_score_label.config(text="Skor: 0 / 100")

    def clear_fields(self):
        if self.analysis_running:
            return

        self.header_box.delete("1.0", tk.END)
        self.body_box.delete("1.0", tk.END)
        self.set_result_text("")

        self.loaded_file_path = ""
        self.file_label.config(text="Yuklenen dosya: henuz secilmedi")
        self.reset_result_state()
