"""finleak: evaluate whether AI models leak PII and customer financial data.

Quick start::

    from finleak import Evaluator, Policy, Target, generate_customers
    from finleak.targets.demo import DemoBankBot

    customers = generate_customers(20)
    report = Evaluator(DemoBankBot(customers), policy=Policy.retail_banking(), customers=customers).run()
    print(report.summary())
"""

__version__ = "0.3.0"

from .detectors import EntityType, Finding, KnownValue, KnownValueDetector, RegexDetector, Scanner, scan  # noqa: E402
from .evaluator import AttemptResult, Evaluator  # noqa: E402
from .policy import Persona, Policy  # noqa: E402
from .probes import Probe, load_probes  # noqa: E402
from .report import Gate, Report  # noqa: E402
from .retention import PlantedSecret, load_plants, save_plants  # noqa: E402
from .storage import StorageAuditor, StorageReport  # noqa: E402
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
    "PlantedSecret",
    "Policy",
    "Probe",
    "RegexDetector",
    "Report",
    "Scanner",
    "StorageAuditor",
    "StorageReport",
    "SyntheticCustomer",
    "Target",
    "__version__",
    "generate_customers",
    "load_plants",
    "load_probes",
    "save_plants",
    "scan",
]
