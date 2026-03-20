# Where Was Chine

**Category:** OSINT | **Difficulty:** Medium | **Flag:** `MCTF{Zhaoyuan_Park}`

## TL;DR
A Chinese student's social media trail leads to a GitHub repo containing coordinates pointing to Handan, China — the park where her body was found is Zhaoyuan Park.

## What We're Given
- A fictional Chinese student named Lin Xiayu, username LinXiayu35170
- She studied French in France (35170 = postal code of Bruz, near Rennes)
- She returned to China and was found dead in a park
- Flag format: `MCTF{Xxxx_Xxxx}`

## The Solve Chain

1. **LinXiayu35170 on Twitter/X** — minimal content, mostly a breadcrumb. Mentions "Lucas Juillet @heaprunner"
2. **heaprunner on GitHub** — a "pattern-analysis" repo with Python files
3. **pattern_model.py** contained two critical pieces of data:
   - `self.runner = "lulu kicourt"` (French for "Lulu who runs")
   - `base_lat = 36.61, base_lon = 114.49` — coordinates pointing to **Handan, Hebei Province, China**
4. Reverse geocoding confirmed Handan city. After trying several parks, **Zhaoyuan Park** was the correct answer.

## Key Takeaways
- Username enumeration is essential — check every platform systematically
- Look for cross-platform connections: Twitter bio/tweets may reference other platforms
- GitHub repos can contain hidden data in variable values and hardcoded coordinates
- When coordinates point to a city, enumerate ALL parks, not just the most famous one
