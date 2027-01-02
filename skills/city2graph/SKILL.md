---
name: city2graph
description: Build, combine, and analyse urban and spatial networks in Python with City2Graph: streets, morphology, GTFS/OSM transit, OD flows, proximity, and PyG. 
category: Business & Marketing
source: antigravity
tags: [python, node, api, ai, workflow, image, rag, cro]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/city2graph
---


# City2Graph

City2Graph (`import city2graph as c2g`) turns geospatial and tabular data into graphs stored as ordinary GeoDataFrames, so that every result can be filtered, joined, mapped, and exported. One set of functions covers streets, buildings, public transport, zones, points, and flows, and the layers can be joined into one graph.

## When to Use

Use it when the question depends on how places are **connected**: along streets, by public transport, by shared borders, by closeness, or by movement of people and goods.

Choose another approach for:

- Map layers, overlays, and joins with no network: GeoPandas alone is enough.
- Turn-by-turn directions, live traffic, or the exact itinerary for one departure time. City2Graph uses average travel times and frequencies.
- Raster data and satellite imagery.
- Social, citation, or other graphs without coordinates: use NetworkX or PyTorch Geometric directly.

## Install

Use a trusted, isolated environment and the project lock. Only install packages if authorized. The examples below target the [1.2.1 release](https://github.com/c2g-dev/city2graph/tree/c5ea945ff34dccf0f28c278bda98c8d55d62a5f9) and the CPU extra is optional.

```bash
python -m pip install city2graph==1.2.1  # core: GeoPandas, NetworkX, rustworkx, DuckDB
python -m pip install matplotlib              # static maps
python -m pip install "city2graph[cpu]==1.2.1"       # optional: PyTorch Geometric conversion
```

The upstream examples target City2Graph 1.2.1. Check with `python -c "import city2graph; print(city2graph.__version__)"`, and use `help(c2g.<function>)` if another version behaves differently.

## Find the right function

City2Graph has eight modules, and each has one reference file. All functions are called as `c2g.<function>`. Start from the data, choose the relation, then choose the analysis or output. Any row of one table can be combined with any row of the next.

### 1. Data at hand

| Starting point | Load | Before building a graph | Read |
| :--- | :--- | :--- | :--- |
| Roads, buildings, parcels, zones, or facilities in any GIS file or table | `gpd.read_file(...)` | `.to_crs(<projected CRS>)`, and `.explode(ignore_index=True)` for roads | [data](references/data.md) |
| **Overture Maps**, open data worldwide: roads, buildings, places, land use, water, administrative areas | `load_overture_data(area=..., types=[...])` | `process_overture_segments(...)` for roads | [data](references/data.md) |
| GTFS feed | `load_gtfs("feed.zip")` | Choose one date and a time window | [transportation](references/transportation.md) |
| Public transport without a feed, from OpenStreetMap | `load_osm_transport(place_name=..., modes=[...])` | Read the assumptions in `get_gtfs_summary(con)` | [transportation](references/transportation.md) |
| Planned routes in tables | `create_gtfs({...}, headway_secs=...)` | Give stops in running order | [transportation](references/transportation.md) |
| Shared bikes or scooters | `load_gbfs("folder/")` | Build points from the station table | [transportation](references/transportation.md) |
| Origin-destination table or matrix | `pd.read_csv(...)` | Matching zone polygons or points | [mobility](references/mobility.md) |
| A spatial NetworkX graph | `nx_to_gdf(graph)` | Confirm the CRS | [utils](references/utils.md) |

Sources can be mixed, for example local facilities on Overture streets with an agency GTFS feed. Reproject everything to the same CRS first.

### 2. Relation to represent

| Relation | Function | Read |
| :--- | :--- | :--- |
| Streets that meet at junctions | `segments_to_graph` | [morphology](references/morphology.md) |
| Buildings, the space around them, and streets | `morphological_graph`, `morphological_graphs` for several radii | [morphology](references/morphology.md) |
| Streets as nodes | `dual_graph` | [utils](references/utils.md) |
| Stops linked by services | `travel_summary_graph` | [transportation](references/transportation.md) |
| Movement between places | `od_matrix_to_graph` | [mobility](references/mobility.md) |
| Zones or parcels that share a border | `contiguity_graph` | [proximity](references/proximity.md) |
| Points near each other, by straight line or along streets | `knn_graph`, `fixed_radius_graph`, `delaunay_graph`, `gabriel_graph`, `relative_neighborhood_graph`, `euclidean_minimum_spanning_tree`, `waxman_graph` | [proximity](references/proximity.md) |
| Features of different layers near each other | `bridge_nodes` | [proximity](references/proximity.md) |
| Points inside polygons | `group_nodes` | [proximity](references/proximity.md) |
| Indirect links through other layers | `add_metapaths`, `add_metapaths_by_weight` | [metapath](references/metapath.md) |

### 3. Analysis or output

| Question or target | Function | Read |
| :--- | :--- | :--- |
| How far, or how long, to the nearest facilities? | `network_costs` (table), `network_cost_matrix` (sparse) | [utils](references/utils.md) |
| What can be reached within a distance or time? | `
