import sys
from pathlib import Path

# ca `import soc_agent` sa mearga cand pytest e rulat din radacina proiectului
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
