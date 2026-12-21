"""Native nft command-file parser prototype (nftables v1.1.7 grammar subset)."""
from .parser import parse, parse_tree
from .modular import parse_modular, ModularSyntaxError, SemanticError
from .emitter import emit
from .includes import IncludeError
from .precompile import collect_declarations, precompile
from .expression_types import check_expressions
from .rule_constants import evaluate_rule_constants
from .control_flow import analyze_control_flow
from .dependencies import analyze_dependencies
from .rule_analysis import analyze_ruleset
from .lowering import lower_to_ir
from .optimization import optimize_ir
from .cfg import build_control_flow_graph

__all__ = [
    "parse", "parse_tree", "parse_modular", "ModularSyntaxError", "SemanticError", "emit", "IncludeError",
    "collect_declarations", "precompile",
    "check_expressions", "evaluate_rule_constants", "analyze_control_flow", "analyze_dependencies",
    "analyze_ruleset", "lower_to_ir", "optimize_ir", "build_control_flow_graph",
]
