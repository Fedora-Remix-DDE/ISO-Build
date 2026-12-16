#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-3.0-or-later
"""Show the installation choice in the DDE Live session."""

import os
from pathlib import Path
import pwd
import sys

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, Gtk


def activate(application):
    window = application.get_active_window()
    if window is not None:
        window.present()
        return

    chinese = any(language.startswith("zh") for language in GLib.get_language_names())
    if chinese:
        title = "欢迎使用 Fedora Remix DDE"
        description = "你可以先体验桌面，也可以现在安装。稍后仍可从桌面打开安装器。"
        install_label, dismiss_label = "安装 Fedora Remix DDE…", "暂不安装"
        launch_error = "安装器启动失败。请重试。"
        notice = ("Fedora Remix DDE 包含修改过的 Fedora 软件和第三方软件。"
                  "未修改的 Fedora 可从 https://fedoraproject.org/ 获取。"
                  "本项目为社区项目，与 Fedora Project 或 Red Hat 无隶属或背书关系。")
    else:
        title = "Welcome to Fedora Remix DDE"
        description = "Try the desktop or install now. You can also open the installer from the desktop later."
        install_label, dismiss_label = "Install Fedora Remix DDE…", "Not Now"
        launch_error = "The installer could not start. Try again."
        notice = ("Fedora Remix DDE contains modified Fedora software and third-party packages. "
                  "Unmodified Fedora is available from https://fedoraproject.org/. "
                  "This community project is not affiliated with or endorsed by the Fedora Project or Red Hat.")

    window = Gtk.ApplicationWindow(application=application, title=title, resizable=False)
    window.set_default_size(560, 380)
    layout = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=20,
                     margin_top=36, margin_bottom=32, margin_start=36, margin_end=36)
    window.set_child(layout)

    icon = Gtk.Image.new_from_icon_name("fedora-dde-installer")
    icon.set_pixel_size(64)
    layout.append(icon)

    heading = Gtk.Label(label=title, wrap=True, justify=Gtk.Justification.CENTER)
    heading.add_css_class("title-1")
    layout.append(heading)
    layout.append(Gtk.Label(label=description, wrap=True, max_width_chars=52,
                            justify=Gtk.Justification.CENTER))

    buttons = Gtk.Box(spacing=12, homogeneous=True, halign=Gtk.Align.CENTER)
    install = Gtk.Button(label=install_label)
    install.add_css_class("suggested-action")
    dismiss = Gtk.Button(label=dismiss_label)
    buttons.append(install)
    buttons.append(dismiss)
    layout.append(buttons)
    status = Gtk.Label(label=launch_error, visible=False, wrap=True)
    layout.append(status)
    notice_label = Gtk.Label(label=notice, wrap=True, max_width_chars=62,
                             justify=Gtk.Justification.CENTER)
    notice_label.add_css_class("dim-label")
    layout.append(notice_label)

    def report_failure(error):
        print(error.message, file=sys.stderr)
        install.set_sensitive(True)
        status.set_visible(True)
        window.present()

    def installation_finished(process, result):
        try:
            process.wait_check_finish(result)
        except GLib.Error as error:
            report_failure(error)
        else:
            window.close()

    def launch(_button):
        install.set_sensitive(False)
        status.set_visible(False)
        try:
            process = Gio.Subprocess.new(
                ["/usr/bin/fedora-dde-installer-launch"], Gio.SubprocessFlags.NONE)
        except GLib.Error as error:
            report_failure(error)
            return
        window.set_visible(False)
        process.wait_check_async(None, installation_finished)

    install.connect("clicked", launch)
    dismiss.connect("clicked", lambda _button: window.close())
    window.set_default_widget(install)
    window.present()


def main():
    if (pwd.getpwuid(os.getuid()).pw_name != "liveuser"
            or "rd.live.image" not in Path("/proc/cmdline").read_text().split()):
        return 0
    application = Gtk.Application(application_id="org.fedoradde.LiveWelcome")
    application.connect("activate", activate)
    return application.run([])


if __name__ == "__main__":
    sys.exit(main())
