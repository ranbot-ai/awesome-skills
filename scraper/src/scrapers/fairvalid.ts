import matter from 'gray-matter';
import { fetchRawContent, getGitHubFileUrl } from '../github.js';
import type { Skill, GitHubRepo } from '../types.js';

export const FAIRVALID_REPO: GitHubRepo = {
  owner: 'moonlitnayeem',
  repo: 'fairvalid-ai',
  branch: 'main',
  skillsPath: 'skills',
};

// First-party MIT instructions; the external hosted service is proprietary.
// Account and OAuth/API key required; 300 shared monthly free credits, then paid.
export async function scrapeFairValidSkills(): Promise<Skill[]> {
  const skills: Skill[] = [];
  for (const slug of ['email-verification', 'fairmatch-leads']) {
    try {
      const skillPath = `${FAIRVALID_REPO.skillsPath}/${slug}/SKILL.md`;
      const content = await fetchRawContent(FAIRVALID_REPO, skillPath);
      const { data: frontmatter, content: markdownContent } = matter(content);
      skills.push({
        id: `fairvalid-${slug}`,
        name: frontmatter.name || slug,
        slug: `fairvalid-${slug}`,
        description: frontmatter.description || `FairValid ${slug} task instructions.`,
        category: 'Business & Marketing',
        source: 'fairvalid',
        repoUrl: 'https://github.com/moonlitnayeem/fairvalid-ai',
        skillUrl: getGitHubFileUrl(FAIRVALID_REPO, skillPath),
        content: markdownContent.slice(0, 5000),
        tags: ['email', 'verification', 'mcp', 'hosted', 'account-required'],
        useCases: [],
        scrapedAt: new Date().toISOString(),
      });
    } catch (err) {
      console.error(`Failed to scrape FairValid ${slug}:`, err);
    }
  }
  return skills;
}
