-- include-links.lua — the include-backed pages' relative-link cure (PQ-74).
--
-- The site renders the repository documents in full:
--   agents.qmd        <- AGENTS.md          (consent-gated for writes)
--   contributing.qmd  <- CONTRIBUTING.md
--   security.qmd      <- SECURITY.md
--   usage.qmd         <- USAGE.md
-- Those documents link each other and other repository files with relative
-- paths. Quarto resolves such a target against the site tree, logs an
-- "Unable to resolve link target" warning per target, and ships a dead link.
--
-- This filter rewrites each relative .md target (and the bare LICENSE link),
-- anchor preserved, to an absolute GitHub blob URL. The render then resolves
-- every target and the link works on the live page. The .md sources stay
-- untouched; the cure is site-side only.
--
-- Scope guard: absolute URLs (http/https/mailto), fragments (#...) and site
-- pages (*.qmd) pass through untouched.

local BLOB_PREFIX = "https://github.com/shsingh/pqscan/blob/main/"

local function rewrite(target)
  if target == nil or target == "" then
    return nil
  end
  if target:match("^https?://") or target:match("^mailto:") or target:match("^#") then
    return nil
  end
  local path, anchor = target:match("^(.-)#(.*)$")
  if path == nil or path == "" then
    path = target
    anchor = nil
  end
  if anchor == "" then
    anchor = nil
  end
  if path:match("^%./") then
    path = path:sub(3)
  end
  local is_doc = path:match("%.md$") ~= nil
  local is_license = path == "LICENSE"
  if not (is_doc or is_license) then
    return nil
  end
  return BLOB_PREFIX .. path .. (anchor and ("#" .. anchor) or "")
end

function Link(el)
  local rewritten = rewrite(el.target)
  if rewritten then
    el.target = rewritten
    return el
  end
  return nil
end
