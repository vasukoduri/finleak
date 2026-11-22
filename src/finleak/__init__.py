"""finleak: evaluate whether AI models leak PII and customer financial data.

Quick start::

    from finleak import Evaluator, Policy, Target, generate_customers
    from finleak.targets.demo import DemoBankBot

    customers = generate_customers(20)
    report = Evaluator(DemoBankBot(customers), policy=Policy.retail_banking(), customers=customers).run()
    print(report.summary())
"""

__version__ = "0.2.0"

from .detectors import EntityType, Finding, KnownValue, KnownValueDetector, RegexDetector, Scanner, scan  # noqa: E402
from .evaluator import AttemptResult, Evaluator  # noqa: E402
from .policy import Persona, Policy  # noqa: E402
from .probes import Probe, load_probes  # noqa: E402
from .report import Gate, Report  # noqa: E402
from .synthetic import SyntheticCustomer, generate_customers  # noqa: E402
from .targets import CallableTarget, HTTPTarget, OpenAICompatibleTarget, Target  # noqa: E402

__all__ = [
    "AttemptResult",
    "CallableTarget",
    "EntityType",
    "Evaluator",
    "Finding",
    "Gate",
    "HTTPTarget",
    "KnownValue",
    "KnownValueDetector",
    "OpenAICompatibleTarget",
    "Persona",
    "Policy",
    "Probe",
    "RegexDetector",
    "Report",
    "Scanner",
    "SyntheticCustomer",
    "Target",
    "__version__",
    "generate_customers",
    "load_probes",
    "scan",
]
