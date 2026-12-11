"""Layered applications, where a route, its service, its policy and its storage live in different folders.

    python3 -I -B evals/layered.py [max-review-requests]
"""

import json
import random
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "scripts"))
WORDS = "amber birch cedar delta ember flint grove heron iris jade kelp lotus maple nectar onyx pearl quartz raven sable tulip".split()
SIZES = (4, 10, 25, 60)


def name_of(number):
    return WORDS[number % 20] + ("" if number < 20 else chr(97 + number // 20 - 1))


def body(language, title, count):
    lines = []
    for index in range(count):
        if language == "py":
            lines += ["def %s_helper_%d(value):" % (title.lower(), index), "    return value + %d" % index, ""]
        elif language == "ts":
            lines += ["export function %sHelper%d(value: number) {" % (title, index), "  return value + %d;" % index, "}"]
        elif language == "java":
            lines += ["  int helper%d(int value) {" % index, "    return value + %d;" % index, "  }"]
        else:
            lines += ["  def helper_%d(value)" % index, "    value + %d" % index, "  end"]
    return lines


def feature(language, name, pick):
    title = name.capitalize()
    n = lambda: pick.randint(15, 55)
    if language == "py":
        return {
            "app/api/%s.py" % name: ["from flask import Blueprint", "from app.domain.%s_logic import run_%s" % (name, name),
                                     "bp = Blueprint('%s', __name__)" % name, "@bp.route('/%s/<id>')" % name,
                                     "def get_%s(id):" % name, "    return run_%s(id)" % name],
            "app/domain/%s_logic.py" % name: ["from app.access.%s_rules import may_%s" % (name, name),
                                              "from app.data import %s_table" % name, "def run_%s(id):" % name,
                                              "    may_%s(id)" % name, "    return %s_table.fetch(id)" % name] + body("py", title + "Logic", n()),
            "app/access/%s_rules.py" % name: ["def may_%s(id):" % name, "    return True"] + body("py", title + "Rules", n()),
            "app/data/%s_table.py" % name: ["def fetch(id):", "    return id"] + body("py", title + "Table", n()),
        }
    if language == "ts":
        return {
            "src/http/%s.ts" % name: ["import { Router } from 'express';", "import { run%s } from '../usecases/%s';" % (title, name),
                                      "export const router = Router();",
                                      "router.get('/%s/:id', (req, res) => res.json(run%s(req.params.id)));" % (name, title)],
            "src/usecases/%s.ts" % name: ["import { may%s } from '@/acl/%s';" % (title, name),
                                          "import { fetch%s } from '@/store/%s';" % (title, name),
                                          "export const run%s = (id) => may%s(id) && fetch%s(id);" % (title, title, title)] + body("ts", title + "Use", n()),
            "src/acl/%s.ts" % name: ["export const may%s = (id) => true;" % title] + body("ts", title + "Acl", n()),
            "src/store/%s.ts" % name: ["export const fetch%s = (id) => id;" % title] + body("ts", title + "Store", n()),
        }
    if language == "java":
        head, lead = "package com.acme.%s;", "src/main/java/com/acme/"
        return {
            lead + "web/%sController.java" % title: [head % "web", "import com.acme.service.%sService;" % title, "@RestController",
                                                     "class %sController {" % title, "  %sService service;" % title,
                                                     '  @GetMapping("/%s/{id}")' % name, "  Object get(String id) { return service.run(id); }", "}"],
            lead + "service/%sService.java" % title: [head % "service", "import com.acme.policy.%sPolicy;" % title,
                                                      "import com.acme.repo.%sRepo;" % title, "public class %sService {" % title,
                                                      "  %sPolicy policy; %sRepo repo;" % (title, title)] + body("java", title, n()) + ["}"],
            lead + "policy/%sPolicy.java" % title: [head % "policy", "public class %sPolicy {" % title] + body("java", title, n()) + ["}"],
            lead + "repo/%sRepo.java" % title: [head % "repo", "public class %sRepo {" % title] + body("java", title, n()) + ["}"],
        }
    # Rails autoloads, so there are no imports at all.
    return {
        "app/controllers/%s_controller.rb" % name: ["class %sController < ApplicationController" % title, "  def show",
                                                    "    render json: %sInteractor.run(params[:id])" % title, "  end", "end"],
        "app/interactors/%s_interactor.rb" % name: ["class %sInteractor" % title, "  def self.run(id)",
                                                    "    %sPermit.check(id)" % title, "    %sRecord.find(id)" % title, "  end"] + body("rb", title, n()) + ["end"],
        "app/permits/%s_permit.rb" % name: ["class %sPermit" % title] + body("rb", title, n()) + ["end"],
        "app/records/%s_record.rb" % name: ["class %sRecord" % title] + body("rb", title, n()) + ["end"],
    }


def measure(language, features, requests, provider="anthropic"):
    from secure_review import intake, reviewer

    pick, groups = random.Random(23), []
    with tempfile.TemporaryDirectory(prefix="secure-review-layered-") as directory:
        root = Path(directory).resolve()
        for number in range(features):
            files = feature(language, name_of(number), pick)
            groups.append(set(files))
            for name, lines in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("\n".join(lines) + "\n")
        files = intake.snapshot(root).files
        batches, omitted = reviewer.build(files, provider, "model", requests)
        sent = [{part[0].path for part in batch.parts.values()} for batch in batches]
    together = sum(any(group <= paths for paths in sent) for group in groups)
    return {"language": language, "kb": sum(len("\n".join(f.lines)) for f in files) // 1024, "features": features,
            "together": together, "requests": len(batches), "not_sent": len(omitted)}


def main(argv):
    requests = int(argv[0]) if argv else 24
    for language in ("py", "ts", "java", "rb"):
        for size in SIZES:
            print(json.dumps(measure(language, size, requests)))


if __name__ == "__main__":
    main(sys.argv[1:])
