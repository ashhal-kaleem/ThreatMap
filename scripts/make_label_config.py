import json
from pathlib import Path
from xml.sax.saxutils import quoteattr

ROOT = Path(__file__).resolve().parent.parent
TECHNIQUES = ROOT / "backend" / "attck" / "techniques.json"
OUT = ROOT / "data" / "labeling" / "label_config.xml"

with open(TECHNIQUES, encoding="utf-8") as f:
    techniques = json.load(f)

choices = ['      <Choice value="OUT_OF_SCOPE" alias="OUT_OF_SCOPE"/>']
for item in techniques:
    value = quoteattr(f"{item['technique_id']} - {item['technique_name']}")
    alias = quoteattr(item["technique_id"])
    choices.append(f"      <Choice value={value} alias={alias}/>")

config = f"""<View>
  <Header value="$report - page $page"/>
  <Text name="sentence" value="$sentence"/>
  <Header value="Did the attacker perform an action in this sentence?"/>
  <Choices name="is_behavior" toName="sentence" choice="single-radio" showInline="true">
    <Choice value="behavior" hotkey="1"/>
    <Choice value="not_behavior" hotkey="2"/>
  </Choices>
  <View visibleWhen="choice-selected" whenTagName="is_behavior" whenChoiceValue="behavior">
    <Header value="Which technique?"/>
    <Choices name="technique" toName="sentence" choice="single-radio">
{chr(10).join(choices)}
    </Choices>
  </View>
</View>
"""

with open(OUT, "w", encoding="utf-8") as f:
    f.write(config)

print("Config written with", len(techniques), "techniques")