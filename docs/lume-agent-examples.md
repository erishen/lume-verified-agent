# Lume 应用示例（经机器验证门通过的写法）

> 由 `lume_reference` 随速查一起返回。这些片段都经过 interp/text/llvm 三后端一致 + 语义核对。
> 入口文件在 `build/<name>.lume`，所以数据模块导入写 `../data/generated/<name>.lume`。

## 示例 1：过滤异常行 + 指标 + 分组聚合（入口）

```lume
//@semantic rows_ok: rows >= 1

import "../data/generated/inventory.lume" as data;

let q: int[] = data.QUANTITY;
let cats: string[] = data.CATEGORY;

let rows: int = 0;
let total: int = 0;
let neg: int = 0;
let i: int = 0;
while (i < len(q)) {
  if (q[i] > 0) { rows = rows + 1; total = total + q[i]; }
  else { neg = neg + 1; }
  i = i + 1;
}
let mean_q: float = float(total) / float(rows);

print("rows = " + str(rows));
print("total_quantity = " + str(total));
print("mean_quantity = " + str(mean_q));
print("negative_count = " + str(neg));

// 分组：按首次出现顺序收集类别名，再逐类回扫聚合（不要用 xs[i] = v，数组元素不能下标赋值）
let names: string[] = [];
i = 0;
while (i < len(cats)) {
  if (q[i] > 0) {
    let c: string = cats[i];
    let seen: bool = false;
    let k: int = 0;
    while (k < len(names)) {
      if (names[k] == c) { seen = true; }
      k = k + 1;
    }
    if (!seen) { names = push(names, c); }
  }
  i = i + 1;
}

print("--- by category ---");
let m: int = 0;
while (m < len(names)) {
  let cnt: int = 0;
  let sum: int = 0;
  let j: int = 0;
  while (j < len(cats)) {
    if (cats[j] == names[m] && q[j] > 0) { cnt = cnt + 1; sum = sum + q[j]; }
    j = j + 1;
  }
  print(names[m] + ": " + str(cnt) + " items, " + str(sum) + " units");
  m = m + 1;
}
```

## 示例 2：派生指标（收入 = 单价 × 数量）+ 最大类别

```lume
//@semantic revenue_nonneg: total_revenue >= 0

import "../data/generated/orders.lume" as data;

let price: float[] = data.PRICE;
let units: int[] = data.UNITS;
let cats: string[] = data.CATEGORY;

let total_revenue: float = 0.0;
let i: int = 0;
while (i < len(price)) {
  total_revenue = total_revenue + price[i] * float(units[i]);
  i = i + 1;
}

// 每个类别的收入（同样：先收集类别名，再逐类回扫）
let names: string[] = [];
i = 0;
while (i < len(cats)) {
  let c: string = cats[i];
  let seen: bool = false;
  let k: int = 0;
  while (k < len(names)) {
    if (names[k] == c) { seen = true; }
    k = k + 1;
  }
  if (!seen) { names = push(names, c); }
  i = i + 1;
}

let top_name: string = "";
let top_rev: float = -1.0;
print("--- by category ---");
let m: int = 0;
while (m < len(names)) {
  let rev: float = 0.0;
  let j: int = 0;
  while (j < len(cats)) {
    if (cats[j] == names[m]) { rev = rev + price[j] * float(units[j]); }
    j = j + 1;
  }
  print(names[m] + ": " + str(rev));
  if (rev > top_rev) { top_rev = rev; top_name = names[m]; }
  m = m + 1;
}
print("top_category = " + top_name);
```

## 示例 3：多文件模块（库 + 入口）

库文件 `lib/stats.lume`（在 `modules` 里提交为 `"lib/stats.lume"`）：

```lume
export func sum_int(xs: int[]): int {
  let s: int = 0;
  let i: int = 0;
  while (i < len(xs)) { s = s + xs[i]; i = i + 1; }
  return s;
}

export func mean_float(xs: float[]): float {
  let s: float = 0.0;
  let i: int = 0;
  while (i < len(xs)) { s = s + xs[i]; i = i + 1; }
  if (len(xs) == 0) { return 0.0; }
  return s / float(len(xs));
}
```

入口 `source`：

```lume
import "lib/stats.lume" as stats;
import "../data/generated/sales.lume" as data;

let total: int = stats.sum_int(data.UNITS);
let avg: float = stats.mean_float(data.PRICE);
print("total_units = " + str(total));
print("mean_price = " + str(avg));
```

> 注意：库文件里的数据导入路径比入口多一层 `../`（库在 `build/lib/` 下）。
> 跨后端最稳的写法是**平行数组 + 标量参数/返回值**；struct 值作为函数参数在 text 后端会被拒。
