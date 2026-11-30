import sys
import os
import random
import string
import dataclasses
from typing import Any, TypeVar, Union

ITERATIONS = 1000

# Add KubeSec-master to sys.path to allow importing parser and constants
sys.path.append(os.path.abspath("KubeSec-master"))

try:
    import parser
    import constants
except ImportError as e:
    print(f"Error importing parser or constants: {e}")
    sys.exit(1)

T = TypeVar("T")

@dataclasses.dataclass
class FuzzResult:
    method_name: str
    input_type: str
    exception_type: str
    exception_message: str
    input_repr: str

def generate_random_string(length: int = 10) -> str:
    return "".join(random.choices(string.printable, k=length))

def generate_nested_dict(depth: int = 5) -> Any:
    if depth <= 0:
        return random.choice([
            random.randint(0, 1000),
            random.uniform(0, 1000),
            generate_random_string(5),
            None,
            True,
            False
        ])
    
    choice = random.random()
    if choice < 0.4:  # Dictionary
        return {generate_random_string(5): generate_nested_dict(depth - 1) for _ in range(random.randint(1, 5))}
    elif choice < 0.7:  # List
        return [generate_nested_dict(depth - 1) for _ in range(random.randint(1, 5))]
    else:  # Leaf
        return generate_nested_dict(0)

def run_fuzzer():
    results: list[FuzzResult] = []

    def record_exception(method_name: str, input_type: str, e: Exception, input_repr: str):
        results.append(FuzzResult(
            method_name=method_name,
            input_type=input_type,
            exception_type=type(e).__name__,
            exception_message=str(e),
            input_repr=input_repr
        ))

    # 1. keyMiner(dic_, value)
    print("Fuzzing keyMiner...")
    for _ in range(ITERATIONS):
        dic = generate_nested_dict(3)
        val = random.choice([generate_random_string(5), 42, None, True])
        try:
            parser.keyMiner(dic, val)
        except Exception as e:
            record_exception("keyMiner", f"dict/list + {type(val).__name__}", e, f"dic={repr(dic)}, val={repr(val)}")

    # 2. getKeyRecursively(dict_, list2hold, depth_)
    print("Fuzzing getKeyRecursively...")
    for _ in range(ITERATIONS):
        dic = generate_nested_dict(3)
        list2hold = []
        depth = random.randint(0, 5)
        try:
            parser.getKeyRecursively(dic, list2hold, depth)
        except Exception as e:
            record_exception("getKeyRecursively", f"dict/list + list + int", e, f"dic={repr(dic)}, depth={depth}")

    # 3. getValuesRecursively(dict_)
    print("Fuzzing getValuesRecursively...")
    for _ in range(ITERATIONS):
        dic = generate_nested_dict(3)
        try:
            list(parser.getValuesRecursively(dic))
        except Exception as e:
            record_exception("getValuesRecursively", "dict/list", e, f"dic={repr(dic)}")

    # 4. getValsFromKey(dict_, target, list_holder)
    print("Fuzzing getValsFromKey...")
    for _ in range(ITERATIONS):
        dic = generate_nested_dict(3)
        target = generate_random_string(5)
        list_holder = []
        try:
            parser.getValsFromKey(dic, target, list_holder)
        except Exception as e:
            record_exception("getValsFromKey", "dict/list + str + list", e, f"dic={repr(dic)}, target={repr(target)}")

    # 5. getSingleDict4MultiDocs(lis_dic)
    print("Fuzzing getSingleDict4MultiDocs...")
    for _ in range(ITERATIONS):
        lis_dic = [generate_nested_dict(2) for _ in range(random.randint(1, 5))]
        try:
            parser.getSingleDict4MultiDocs(lis_dic)
        except Exception as e:
            record_exception("getSingleDict4MultiDocs", "list[dict/list]", e, f"lis_dic={repr(lis_dic)}")

    # 6. checkParseError(path_script)
    print("Fuzzing checkParseError...")
    # Create some temporary files
    for i in range(5):
        filename = f"temp_test_{i}.yaml"
        with open(filename, "w") as f:
            if i == 0: f.write("invalid: : yaml")
            elif i == 1: f.write("key: [unclosed list")
            else: f.write("key: value")
        
        try:
            parser.checkParseError(filename)
        except Exception as e:
            record_exception("checkParseError", "str (path)", e, f"path={filename}")
        finally:
            if os.path.exists(filename):
                os.remove(filename)

    # 7. count_initial_comment_line (filepath)
    print("Fuzzing count_initial_comment_line...")
    for i in range(5):
        filename = f"temp_comment_{i}.yaml"
        with open(filename, "w") as f:
            f.write("# comment\n# comment\n---\nkey: value")
        try:
            parser.count_initial_comment_line(filename)
        except Exception as e:
            record_exception("count_initial_comment_line", "str (path)", e, f"path={filename}")
        finally:
            if os.path.exists(filename):
                os.remove(filename)

    # 8. update_json_paths (paths)
    print("Fuzzing update_json_paths...")
    for _ in range(ITERATIONS):
        paths = [generate_random_string(5) for _ in range(random.randint(1, 5))]
        # Add some edge case paths
        paths.append("[0].metadata.name")
        paths.append("app.kubernetes.io/release")
        try:
            parser.update_json_paths(paths)
        except Exception as e:
            record_exception("update_json_paths", "list[str]", e, f"paths={repr(paths)}")

    # 9. checkIfValidK8SYaml(path2yaml)
    print("Fuzzing checkIfValidK8SYaml...")
    for i in range(5):
        filename = f"temp_k8s_{i}.yaml"
        with open(filename, "w") as f:
            if i == 0: f.write("apiVersion: v1\nkind: Pod\nmetadata:\n  name: test")
            elif i == 1: f.write("invalid yaml")
            else: f.write("something: else")
        try:
            parser.checkIfValidK8SYaml(filename)
        except Exception as e:
            record_exception("checkIfValidK8SYaml", "str (path)", e, f"path={filename}")
        finally:
            if os.path.exists(filename):
                os.remove(filename)

    # 10. checkIfWeirdYAML(yaml_script)
    print("Fuzzing checkIfWeirdYAML...")
    for _ in range(ITERATIONS):
        yaml_script = generate_random_string(20)
        # Inject some weird paths
        if random.random() < 0.5:
            yaml_script += constants.WEIRD_PATHS[0]
        try:
            parser.checkIfWeirdYAML(yaml_script)
        except Exception as e:
            record_exception("checkIfWeirdYAML", "str", e, f"yaml_script={repr(yaml_script)}")

    # Write results to fuzz_results.txt
    with open("fuzz_results.txt", "w") as f:
        if not results:
            f.write("No exceptions caught during fuzzing.\n")
        else:
            # Group by exception type and message
            grouped: dict[tuple[str, str, str], list[FuzzResult]] = {}
            for r in results:
                key = (r.method_name, r.exception_type, r.exception_message)
                if key not in grouped:
                    grouped[key] = []
                grouped[key].append(r)
            
            f.write(f"Fuzzing Results - Found {len(results)} total exceptions\n")
            f.write("================================================\n\n")
            for (method, ex_type, ex_msg), group in grouped.items():
                f.write(f"Method: {method}\n")
                f.write(f"Exception: {ex_type}: {ex_msg}\n")
                f.write(f"Count: {len(group)}\n")
                f.write("First occurrence input:\n")
                f.write(f"{group[0].input_repr}\n")
                f.write("-" * 40 + "\n")

    print(f"Fuzzing complete. Found {len(results)} exceptions. Results written to fuzz_results.txt")

if __name__ == "__main__":
    run_fuzzer()
