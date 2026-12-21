from syntia.symbolic_execution.miasm_utils import SubIRA64, SubIRA32

from miasm2.ir.symbexec import SymbolicExecutionEngine
from miasm2.analysis.machine import Machine
from miasm2.core.locationdb import LocationDB

class MiasmSEOracle:

    def __init__(self, code, architecture):
        self.code = code
        self.loc_db = LocationDB()
        self.machine = Machine(architecture)
        self.mdis = self.machine.dis_engine(code, loc_db=self.loc_db)
        self.ira = SubIRA64(self.mdis.loc_db)
        self.ircfg = self.ira.new_ircfg()
        self.se_engine = SymbolicExecutionEngine(self.ira, self.machine.mn.regs.regs_init)

    def determine_ira(self, architecture):
        if architecture == "x86_64":
            return SubIRA64(self.mdis.loc_db)
        elif architecture == "x86_32":
            return SubIRA32(self.mdis.loc_db)
        else:
            raise NotImplementedError("Architecture {} not supported".format(architecture))

    def execute(self):
        addr = 0
        while addr < len(self.code):
            basic_block = self.mdis.dis_block(addr)
            self.ira.add_asmblock_to_ircfg(basic_block, self.ircfg, gen_pc_updt=False)
            ir_block = self.ircfg.get_block(addr)
            self.se_engine.emulbloc(ir_block)
            addr = basic_block.get_range()[1]

