import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  ORCAD_MOBILE_WEB_MANIFEST,
  ORCAD_VERSION,
  orcadArtifactFilenames
} from '../../../../src/shared/remote-runtime/orcad-distribution/orcad-artifacts.ts'
import { orcadStandaloneArtifactFilenames } from '../../../../src/shared/remote-runtime/orcad-distribution/orcad-standalone-artifacts.ts'
import { readOrcadMobileWebAssetFilenames } from './orcad-mobile-web-bundle.mjs'

/** The runtime enters through `.runtime-node`'s executableSha256 string, never its bytes (design D2). */
export function computeOrcadFullVersion(
  artifactDir,
  { target, agentBrowserFilename, standalone = false, rustHelperFilenames = [] }
) {
  const hash = createHash('sha256')
  const skipMobileWeb = process.env.ORCAD_SKIP_MOBILE_WEB === '1'
  const filenames = standalone
    ? orcadStandaloneArtifactFilenames(
        target,
        existsSync(join(artifactDir, ORCAD_MOBILE_WEB_MANIFEST))
          ? readOrcadMobileWebAssetFilenames(artifactDir)
          : null
      )
    : orcadArtifactFilenames(target, readOrcadMobileWebAssetFilenames(artifactDir))
  for (const filename of filenames) {
    if (skipMobileWeb && filename === ORCAD_MOBILE_WEB_MANIFEST) {
      continue
    }
    const artifactPath = join(artifactDir, filename)
    if (!existsSync(artifactPath)) {
      const manifestFile = standalone
        ? 'src/shared/remote-runtime/orcad-distribution/orcad-standalone-artifacts.ts'
        : 'src/shared/remote-runtime/orcad-distribution/orcad-artifacts.ts'
      throw new Error(
        `orcad declares ${filename} in ${standalone ? 'STANDALONE_COMMON_FILES' : 'ORCAD_ARTIFACTS'} ` +
          `but never emitted it. Add the build step, or drop it from ${manifestFile}.`
      )
    }
    hash.update(readFileSync(artifactPath))
  }
  for (const filename of rustHelperFilenames) {
    hash.update(readFileSync(join(artifactDir, filename)))
  }
  if (agentBrowserFilename && existsSync(join(artifactDir, agentBrowserFilename))) {
    hash.update(readFileSync(join(artifactDir, agentBrowserFilename)))
  }
  return `${ORCAD_VERSION}+${hash.digest('hex').slice(0, 12)}`
}
