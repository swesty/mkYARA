from __future__ import print_function
import idaapi
import ida_kernwin
import ida_bytes
import ida_idaapi
import ida_nalt
import ida_ida

from mkyara import (
    YaraGenerator,
)
from capstone import (
    CS_ARCH_X86,
    CS_MODE_16,
    CS_MODE_32,
    CS_MODE_64
)
from PyQt5 import QtGui, QtWidgets
from PyQt5.QtCore import Qt

INSTRUCTION_SET_MAPPING = {
    'metapc': CS_ARCH_X86,
}


def get_input_file_hash():
    return ida_nalt.retrieve_input_file_md5()


def get_selection():
    selection, start, end = ida_kernwin.read_range_selection(None)
    if not selection:
        ea = ida_kernwin.get_screen_ea()
        start = ida_bytes.get_item_head(ea)
        end = ida_bytes.get_item_end(ea)
        if start == idaapi.BADADDR or end == idaapi.BADADDR:
            raise RuntimeError("Unable to determine selection or cursor position")
    return start, end


""" def get_inf_structure_bitness(info):
    bits = 16
    if info.is_64bit():
        bits = 64
    elif info.is_32bit():
        bits = 32
    return bits """


def get_arch_info():
    #info = idaapi.get_inf_structure()
    proc = ida_ida.inf_get_procname().lower()
    bits = ida_ida.inf_get_app_bitness()
    instruction_set = None
    instruction_mode = None

    if proc == 'metapc':
        instruction_set = CS_ARCH_X86
        if bits == 16:
            instruction_mode = CS_MODE_16
        elif bits == 32:
            instruction_mode = CS_MODE_32
        elif bits == 64:
            instruction_mode = CS_MODE_64
    return instruction_set, instruction_mode


class YaraRuleDialog(QtWidgets.QDialog):
    def __init__(self, parent, start_addr, end_addr, yara_rule):
        super(YaraRuleDialog, self).__init__(parent)
        self.start_addr = start_addr
        self.end_addr = end_addr
        self.yara_rule = yara_rule
        self.populate_form()

    def populate_form(self):
        self.setWindowTitle('mkYARA :: Generated Yara Rule')
        self.resize(800, 600)
        self.layout = QtWidgets.QVBoxLayout(self)
        self.top_layout = QtWidgets.QHBoxLayout()
        self.bottom_layout = QtWidgets.QHBoxLayout()
        self.bottom_layout.setAlignment(Qt.AlignRight | Qt.AlignBottom)
        # layout.addStretch()

        self.layout.addWidget(QtWidgets.QLabel("Generated Yara rule from 0x{:x} to 0x{:x}".format(self.start_addr, self.end_addr)))
        self.text_edit = QtWidgets.QTextEdit()
        font = QtGui.QFont()
        font.setFamily("Consolas")
        font.setStyleHint(QtGui.QFont.Monospace)
        font.setFixedPitch(True)
        font.setPointSize(10)
        self.text_edit.setFont(font)
        metrics = QtGui.QFontMetrics(font)
        self.text_edit.setTabStopWidth(4 * metrics.width(' '))

        self.text_edit.insertPlainText(self.yara_rule)
        self.layout.addWidget(self.text_edit)

        self.ok_btn = QtWidgets.QPushButton("OK")
        self.ok_btn.setFixedWidth(100)
        self.ok_btn.clicked.connect(self.ok_btn_clicked)
        self.bottom_layout.addWidget(self.ok_btn)

        self.layout.addLayout(self.top_layout)
        self.layout.addLayout(self.bottom_layout)

    def ok_btn_clicked(self):
        self.close()


class mkYARAPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_FIX
    comment = "mkYARA Plugin"
    help = "mkYARA Plugin"
    wanted_name = "mkYARA"
    wanted_hotkey = ""
    dialog = None

    def init(self):
        actions = [
            ('mkYARA:generate_loose_yara', 'Generate Loose Yara Rule', 
             lambda: self.generate_yara_rule("loose"), None, 'Generate loose yara rule'),
            ('mkYARA:generate_normal_yara', 'Generate Normal Yara Rule',
             lambda: self.generate_yara_rule("normal"), 'Ctrl+Y', 'Generate normal yara rule'),
            ('mkYARA:generate_strict_yara', 'Generate Strict Yara Rule',
             lambda: self.generate_yara_rule("strict"), None, 'Generate strict yara rule'),
            ('mkYARA:generate_data_yara', 'Generate Data Yara Rule',
             lambda: self.generate_yara_rule("normal", is_data=True), None, 'Generate data yara rule')
        ]

        for action_id, text, handler, shortcut, tooltip in actions:
            action = idaapi.action_desc_t(
                action_id,
                text,
                generic_handler(handler),
                shortcut,
                tooltip,
                199
            )
            idaapi.register_action(action)

        self.ui_hooks = mkYARAUIHooks()
        self.ui_hooks.hook()
        print('mkYARA :: Plugin Started')
        return idaapi.PLUGIN_KEEP

    def generate_yara_rule(self, mode, is_data=False):
        try:
            start, end = get_selection()
            size = end - start
            data = ida_bytes.get_bytes(start, size)
            if not data:
                raise RuntimeError("Failed to read bytes from IDA database")
                
            ins_set, ins_mode = get_arch_info()
            yr_gen = YaraGenerator(mode, ins_set, ins_mode)
            yr_gen.add_chunk(data, offset=start, is_data=is_data)
            rule_obj = yr_gen.generate_rule()
            file_hash = get_input_file_hash()
            rule_obj.metas["hash"] = f"\"{file_hash}\""
            rule = rule_obj.get_rule_string()
            
            self.dialog = YaraRuleDialog(None, start, end, rule)
            self.dialog.show()
            
        except Exception as e:
            ida_kernwin.warning(f"Failed to generate YARA rule: {str(e)}")

    def term(self):
        self.ui_hooks.unhook()

    def run(self, arg):
        pass


def generic_handler(callback):
    class Handler(idaapi.action_handler_t):
            def __init__(self):
                idaapi.action_handler_t.__init__(self)

            def activate(self, ctx):
                callback()
                return 1

            def update(self, ctx):
                return idaapi.AST_ENABLE_ALWAYS
    return Handler()


class mkYARAUIHooks(idaapi.UI_Hooks):
    def populating_widget_popup(self, form, popup):
        pass

    def finish_populating_widget_popup(self, form, popup):
        idaapi.attach_action_to_popup(form, popup, "mkYARA:generate_loose_yara", "mkYARA/")
        idaapi.attach_action_to_popup(form, popup, "mkYARA:generate_normal_yara", "mkYARA/")
        idaapi.attach_action_to_popup(form, popup, "mkYARA:generate_strict_yara", "mkYARA/")
        idaapi.attach_action_to_popup(form, popup, "mkYARA:generate_data_yara", "mkYARA/")


plugin = mkYARAPlugin()
def PLUGIN_ENTRY():
    global plugin
    return plugin