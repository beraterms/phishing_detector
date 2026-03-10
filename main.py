"""
main.py

Phishing Email Detection Tool
Python Programlama Dersi Projesi

Bu dosya GUI arayüzünü başlatır.
"""

import tkinter as tk
from src.gui import PhishingGUI


def main():
    root = tk.Tk()
    app = PhishingGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()